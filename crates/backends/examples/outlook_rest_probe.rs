//! Live probe of Hyperbox's OutlookService REST v2.0 backend against a real M365 mailbox.
//! Usage:
//!   cargo run -p hyperbox-backends --example outlook_rest_probe -- /workspace/temp/owa9199-refreshed.json

use std::sync::Arc;

use hyperbox_auth::{MICROSOFT, MICROSOFT_OUTLOOK_REST, OAuth, OAuthClient, Tokens};
use hyperbox_core::contract::calendar::CalendarSource;
use hyperbox_core::contract::source::{Change, MailSource};
use hyperbox_graph::{Graph, GraphMail, MailboxLimit};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/workspace/temp/owa9199-refreshed.json".to_owned());
    let raw = std::fs::read_to_string(&path)?;
    let tf: serde_json::Value = serde_json::from_str(&raw)?;
    let refresh_token = tf["refresh_token"]
        .as_str()
        .ok_or("missing refresh_token")?
        .to_owned();

    let client = OAuthClient::new(&MICROSOFT, "9199bf20-a13f-4107-85dc-02114787ef48", None)?;
    let oauth = OAuth::new(client, MICROSOFT.endpoints())?;
    let tokens = Arc::new(Tokens::new(oauth, refresh_token));
    let token_source = tokens.token_source(&MICROSOFT_OUTLOOK_REST)?;

    let limit = MailboxLimit::new();
    let mail = GraphMail::new_outlook_rest(Arc::clone(&token_source), &limit)?.with_window(7);

    let caps = mail.connect().await?;
    println!("connect(): {caps:?}");

    let folders = mail.folders().await?;
    println!("folders(): {} folders", folders.len());
    for f in folders.iter().take(8) {
        println!("  - {:?} {:?} ({})", f.role, f.name, f.remote_id);
    }

    let first = mail.sync(None, 5).await?;
    println!(
        "sync(None, 5): {} changes, more={}, cursor_len={}",
        first.changes.len(),
        first.more,
        first.cursor.0.len()
    );
    let mut first_msg_id = None;
    for ch in &first.changes {
        if let Change::Summary(msg) = ch {
            if first_msg_id.is_none() {
                first_msg_id = Some(msg.remote_id.clone());
            }
            println!(
                "  * folders={:?} id={} flags={:?}",
                msg.folders, msg.remote_id, msg.flags
            );
        }
    }

    let second = mail.sync(Some(&first.cursor), 5).await?;
    println!(
        "sync(Some(cursor), 5): {} changes, more={}",
        second.changes.len(),
        second.more
    );

    if let Some(id) = first_msg_id {
        let mime = mail.body(&id).await?;
        println!("body({id}): {} bytes", mime.len());
    }

    let cal = Graph::new_outlook_rest(token_source, &limit)?;
    let cals = cal.calendars().await?;
    println!("calendars(): {} calendars", cals.len());
    for c in &cals {
        println!("  - {} (primary={})", c.name, c.is_default);
    }
    let primary = CalendarSource::calendars(&cal).await?;
    println!("CalendarSource::calendars(): {} primary", primary.len());

    Ok(())
}
