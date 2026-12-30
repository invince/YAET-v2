//! Serial-port connector backed by `serial2`, matching v1's `serial-terminal`
//! behaviour: raw byte streaming, configurable line settings and flow control.

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serial2::{CharSize, FlowControl, Parity, SerialPort, Settings, StopBits};
use tokio::sync::mpsc;

const READ_POLL_TIMEOUT: Duration = Duration::from_millis(50);

#[derive(Debug, Clone)]
pub struct SerialError {
    pub code: String,
    pub message: String,
}

impl SerialError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for SerialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for SerialError {}

#[derive(Debug, Clone)]
pub struct SerialConfig {
    pub path: String,
    pub baud_rate: u32,
    pub data_bits: u8,
    pub stop_bits: f32,
    pub parity: String,
    pub rtscts: bool,
    pub xon: bool,
    pub xoff: bool,
}

impl Default for SerialConfig {
    fn default() -> Self {
        Self {
            path: String::new(),
            baud_rate: 9600,
            data_bits: 8,
            stop_bits: 1.0,
            parity: "none".into(),
            rtscts: false,
            xon: false,
            xoff: false,
        }
    }
}

#[derive(Debug, Clone)]
pub enum SerialEvent {
    Data(Vec<u8>),
    Disconnect { error: Option<String> },
}

#[derive(Debug, Clone)]
pub struct SerialPortInfo {
    pub path: String,
    pub manufacturer: String,
    pub friendly_name: String,
}

/// Enumerate serial ports using `serial2`. Metadata is best-effort from sysfs;
/// unsupported platforms simply return an empty list (matching v1's catch).
pub fn list_ports() -> Vec<SerialPortInfo> {
    let paths = SerialPort::available_ports().unwrap_or_default();
    paths
        .into_iter()
        .map(|path| {
            let display = path.to_string_lossy().into_owned();
            let manufacturer = sysfs_manufacturer(&path).unwrap_or_default();
            let friendly_name = if manufacturer.is_empty() {
                display.clone()
            } else {
                format!("{display} ({manufacturer})")
            };
            SerialPortInfo {
                path: display,
                manufacturer,
                friendly_name,
            }
        })
        .collect()
}

fn sysfs_manufacturer(path: &PathBuf) -> Option<String> {
    let name = path.file_name()?.to_string_lossy();
    let base = PathBuf::from("/sys/class/tty").join(name.as_ref()).join("device");
    for key in ["manufacturer", "product"] {
        if let Ok(raw) = std::fs::read_to_string(base.join(key)) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn parity_from_str(raw: &str) -> Result<Parity, SerialError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "none" => Ok(Parity::None),
        "odd" => Ok(Parity::Odd),
        "even" => Ok(Parity::Even),
        other => Err(SerialError::new(
            "SERIAL_CONFIG_ERROR",
            format!("Unsupported parity: {other}"),
        )),
    }
}

fn char_size_from_bits(bits: u8) -> Result<CharSize, SerialError> {
    match bits {
        5 => Ok(CharSize::Bits5),
        6 => Ok(CharSize::Bits6),
        7 => Ok(CharSize::Bits7),
        8 => Ok(CharSize::Bits8),
        other => Err(SerialError::new(
            "SERIAL_CONFIG_ERROR",
            format!("Unsupported data bits: {other}"),
        )),
    }
}

fn stop_bits_from_f32(bits: f32) -> Result<StopBits, SerialError> {
    if (bits - 1.0).abs() < f32::EPSILON {
        Ok(StopBits::One)
    } else if (bits - 2.0).abs() < f32::EPSILON {
        Ok(StopBits::Two)
    } else {
        Err(SerialError::new(
            "SERIAL_CONFIG_ERROR",
            format!("Unsupported stop bits: {bits}"),
        ))
    }
}

fn apply_settings(config: &SerialConfig, mut settings: Settings) -> std::io::Result<Settings> {
    settings.set_raw();
    let baud = if config.baud_rate == 0 { 9600 } else { config.baud_rate };
    settings.set_baud_rate(baud)?;
    settings.set_char_size(char_size_from_bits(config.data_bits).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, e.message)
    })?);
    settings.set_stop_bits(stop_bits_from_f32(config.stop_bits).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, e.message)
    })?);
    settings.set_parity(parity_from_str(&config.parity).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, e.message)
    })?);
    let flow = if config.rtscts {
        FlowControl::RtsCts
    } else if config.xon || config.xoff {
        FlowControl::XonXoff
    } else {
        FlowControl::None
    };
    settings.set_flow_control(flow);
    Ok(settings)
}

pub struct SerialPty {
    writer: SerialPort,
    closed: Arc<AtomicBool>,
}

impl SerialPty {
    /// Open a serial port and start streaming bytes to `events`.
    pub fn open(
        config: SerialConfig,
        events: mpsc::UnboundedSender<SerialEvent>,
    ) -> Result<Self, SerialError> {
        let path = config.path.trim().to_string();
        if path.is_empty() {
            return Err(SerialError::new(
                "SERIAL_CONNECTION_ERROR",
                "Serial port path is required",
            ));
        }
        let mut port = SerialPort::open(&path, |settings| apply_settings(&config, settings))
            .map_err(|err| {
                SerialError::new(
                    "SERIAL_CONNECTION_ERROR",
                    format!("Failed to open serial port {path}: {err}"),
                )
            })?;
        let _ = port.set_read_timeout(READ_POLL_TIMEOUT);
        let reader = port.try_clone().map_err(|err| {
            SerialError::new(
                "SERIAL_CONNECTION_ERROR",
                format!("Failed to clone serial port {path}: {err}"),
            )
        })?;
        let closed = Arc::new(AtomicBool::new(false));
        let closed_bg = Arc::clone(&closed);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                if closed_bg.load(Ordering::SeqCst) {
                    let _ = events.send(SerialEvent::Disconnect { error: None });
                    break;
                }
                match reader.read(&mut buf) {
                    Ok(0) => continue,
                    Ok(n) => {
                        if events.send(SerialEvent::Data(buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue
                    }
                    Err(err) => {
                        if !closed_bg.load(Ordering::SeqCst) {
                            let _ = events.send(SerialEvent::Disconnect {
                                error: Some(format!("Serial port error on {path}: {err}")),
                            });
                        }
                        break;
                    }
                }
            }
        });
        Ok(Self {
            writer: port,
            closed,
        })
    }

    pub fn write(&self, data: Vec<u8>) -> bool {
        if self.closed.load(Ordering::SeqCst) {
            return false;
        }
        if let Err(err) = self.writer.write_all(&data) {
            let _ = err;
            return false;
        }
        let _ = self.writer.flush();
        true
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}
