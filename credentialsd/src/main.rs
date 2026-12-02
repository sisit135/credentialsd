mod credential_service;
mod dbus;
mod gateway;
mod model;
mod uhid_hybrid;
mod webauthn;

use std::error::Error;

use credential_service::nfc::InProcessNfcHandler;
use tokio::sync::mpsc;

use crate::{
    credential_service::{
        CredentialService, hybrid::InternalHybridHandler, usb::InProcessUsbHandler,
    },
    dbus::CredentialRequestControllerClient,
};

pub const DBUS_SERVICE_NAME: &str = "xyz.iinuwa.credentialsd.Credentials";

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("--uhid-hybrid") {
        // Never let RUST_LOG=trace expose CTAP/PIN data or the QR secret.
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::ERROR)
            .with_writer(std::io::stderr)
            .init();
        if uhid_hybrid::run().await.is_err() {
            eprintln!("Hybrid HID session ended with an error.");
            std::process::exit(1);
        }
        return;
    }
    // Initialize logger
    tracing_subscriber::fmt::init();

    println!("Starting...");
    run().await.unwrap();
}

async fn run() -> Result<(), Box<dyn Error>> {
    print!("Starting D-Bus public client service...");
    let (incoming_request_tx, incoming_request_rx) = mpsc::channel(2);
    let request_controller = CredentialRequestControllerClient {
        initiator: incoming_request_tx,
    };
    let dbus_conn = gateway::start_gateway(request_controller).await?;
    println!(" ✅");

    // initialize client to interact with UI
    let credential_service = CredentialService::new(
        InternalHybridHandler::new(),
        InProcessNfcHandler {},
        InProcessUsbHandler {},
    );
    let flow_control_svc = dbus::start_flow_control_service(
        dbus_conn.clone(),
        incoming_request_rx,
        credential_service,
    )
    .await?;

    println!("Waiting for messages...");
    tokio::signal::ctrl_c()
        .await
        .map_err(|err| format!("Failed to wait for shutdown signals: {err}. Shutting down"))?;

    flow_control_svc.abort();
    Ok(())
}
