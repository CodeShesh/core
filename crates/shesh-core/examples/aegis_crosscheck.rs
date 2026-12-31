use std::io::{Read, Write};
use std::process::ExitCode;

use serde::Deserialize;
use shesh_core::portable::{decrypt_aegis_vault, export_aegis_encrypted, is_aegis_encrypted};
use shesh_core::vault::{Credential, PendingEdits};
use uuid::Uuid;

#[derive(Deserialize)]
struct Row {
    label: String,
    account: Option<String>,
    secret_base32: String,
    algorithm: String,
    digits: u32,
    period: u64,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
enum Request {
    Seal { password: String, rows: Vec<Row> },
    Open { password: String, vault: String },
}

fn credential(row: Row) -> Credential {
    Credential {
        id: Uuid::new_v4(),
        label: row.label,
        account: row.account,
        secret_base32: row.secret_base32,
        algorithm: row.algorithm,
        digits: row.digits,
        period: row.period,
        folder_ids: Vec::new(),
        logo: None,
        server_id: None,
        created_at: 0,
        updated_at: 0,
        deleted: false,
        is_shared: false,
        shared_by: None,
        collection_ids: Vec::new(),
        server_revision: None,
        pending: PendingEdits::default(),
        create_attempt: None,
        rejected: Default::default(),
        position: None,
    }
}

fn answer(request: Request) -> Result<String, String> {
    match request {
        Request::Seal { password, rows } => {
            let creds: Vec<Credential> = rows.into_iter().map(credential).collect();
            let refs: Vec<&Credential> = creds.iter().collect();
            export_aegis_encrypted(&refs, &password).map_err(|e| e.code().to_string())
        }
        Request::Open { password, vault } => {
            if !is_aegis_encrypted(&vault) {
                return Err("aegis_not_detected".to_string());
            }
            decrypt_aegis_vault(&vault, &password).map_err(|e| e.code().to_string())
        }
    }
}

fn main() -> ExitCode {
    let mut input = String::new();
    if std::io::stdin().read_to_string(&mut input).is_err() {
        eprintln!("stdin_unreadable");
        return ExitCode::FAILURE;
    }
    let request: Request = match serde_json::from_str(&input) {
        Ok(request) => request,
        Err(_) => {
            eprintln!("bad_request");
            return ExitCode::FAILURE;
        }
    };
    match answer(request) {
        Ok(output) => {
            let mut stdout = std::io::stdout();
            if stdout.write_all(output.as_bytes()).is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(code) => {
            eprintln!("{code}");
            ExitCode::FAILURE
        }
    }
}
