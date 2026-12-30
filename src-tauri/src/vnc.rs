//! Tauri adapter for the VNC WebSocket proxy (logic lives in `yaet_ops::vnc`).

use std::sync::Arc;

use tauri::{AppHandle, Emitter};

pub use yaet_ops::vnc::{VncState};

fn event_sink(app: AppHandle) -> yaet_ops::vnc::EventSink {
    yaet_ops::vnc::EventSink(Arc::new(move |channel: &str, payload: serde_json::Value| {
        let name = if channel.starts_with("session.") {
            crate::support::event_name(channel)
        } else {
            channel.to_string()
        };
        let _ = app.emit(&name, payload);
    }))
}

pub async fn open_vnc(app: AppHandle, state: &VncState, id: String, host: String, port: u16) -> Result<u16, String> {
    yaet_ops::vnc::open_vnc(event_sink(app), state, id, host, port).await
}

pub fn close_vnc(state: &VncState, id: &str) -> bool {
    yaet_ops::vnc::close_vnc(state, id)
}
