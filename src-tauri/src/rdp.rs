//! Tauri adapter for the RDP RDCleanPath proxy (logic lives in `yaet_ops::rdp`).

use std::sync::Arc;

use tauri::{AppHandle, Emitter};

pub use yaet_ops::rdp::RdpState;

fn event_sink(app: AppHandle) -> yaet_ops::rdp::EventSink {
    yaet_ops::rdp::EventSink(Arc::new(move |channel: &str, payload: serde_json::Value| {
        let _ = app.emit(channel, payload);
    }))
}

pub async fn open_rdp(app: AppHandle, state: &RdpState, id: String, host: String, port: u16) -> Result<u16, String> {
    yaet_ops::rdp::open_rdp(event_sink(app), state, id, host, port).await
}

pub fn close_rdp(state: &RdpState, id: &str) -> bool {
    yaet_ops::rdp::close_rdp(state, id)
}
