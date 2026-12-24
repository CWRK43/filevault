use std::path::Path;

use filevault_core::{
    decrypted_name, encrypt_file, encrypted_name, EncryptOptions, Error as VaultError, Profile,
    Report,
};
use serde::Serialize;
use tauri::Emitter;
use zeroize::Zeroizing;

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct Progress {
    done: u64,
    total: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportDto {
    original_name: String,
    original_size: u64,
    output_size: u64,
    profile: u8,
    output_path: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FileInfoDto {
    path: String,
    name: String,
    size: u64,
    is_vault: bool,
    suggested_output_name: String,
}

fn err_string(e: VaultError) -> String {
    // "code|detail" — the UI translates the code, detail is a fallback.
    format!("{}|{}", e.code(), e)
}

fn validate_path(p: &str) -> Result<(), String> {
    if p.is_empty() || p.len() > 4096 || p.contains('\0') {
        return Err("invalid_path|invalid path".into());
    }
    Ok(())
}

fn to_dto(report: Report, output_path: String) -> ReportDto {
    ReportDto {
        original_name: report.original_name,
        original_size: report.original_size,
        output_size: report.output_size,
        profile: report.profile as u8,
        output_path,
    }
}

/// Metadata for a picked/dropped file so the UI can show its name and
/// size and prefill a safe output name. Reads no file content.
#[tauri::command]
fn file_info(path: String) -> Result<FileInfoDto, String> {
    validate_path(&path)?;
    let p = Path::new(&path);
    let meta = std::fs::metadata(p).map_err(|e| format!("io|{e}"))?;
    if !meta.is_file() {
        return Err("not_a_file|input is not a regular file".into());
    }
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let is_vault = name.to_ascii_lowercase().ends_with(".fvlt");
    let suggested_output_name = if is_vault {
        decrypted_name(&name)
    } else {
        encrypted_name(&name)
    };
    Ok(FileInfoDto {
        path,
        name,
        size: meta.len(),
        is_vault,
        suggested_output_name,
    })
}

#[tauri::command]
fn path_exists(path: String) -> Result<bool, String> {
    validate_path(&path)?;
    Ok(std::fs::symlink_metadata(Path::new(&path)).is_ok())
}

#[tauri::command]
async fn encrypt(
    app: tauri::AppHandle,
    input: String,
    output: String,
    password: String,
    compatible: bool,
    overwrite: bool,
) -> Result<ReportDto, String> {
    validate_path(&input)?;
    validate_path(&output)?;
    // The password lives only in this zeroizing buffer and the core's
    // derived key; it is never written to disk or logged.
    let password = Zeroizing::new(password);
    let output_for_dto = output.clone();
    let report = tauri::async_runtime::spawn_blocking(move || {
        let options = EncryptOptions {
            profile: if compatible {
                Profile::Compatible
            } else {
                Profile::Strong
            },
            overwrite,
            kdf_override: None,
        };
        let mut last_pct: i64 = -1;
        encrypt_file(
            Path::new(&input),
            Path::new(&output),
            &password,
            options,
            &mut |done, total| {
                let pct = done.saturating_mul(100).checked_div(total).unwrap_or(100) as i64;
                if pct != last_pct {
                    last_pct = pct;
                    let _ = app.emit("vault-progress", Progress { done, total });
                }
            },
        )
    })
    .await
    .map_err(|e| format!("io|{e}"))?
    .map_err(err_string)?;
    Ok(to_dto(report, output_for_dto))
}

#[tauri::command]
async fn decrypt(
    app: tauri::AppHandle,
    input: String,
    output: String,
    password: String,
    overwrite: bool,
) -> Result<ReportDto, String> {
    validate_path(&input)?;
    validate_path(&output)?;
    let password = Zeroizing::new(password);
    let output_for_dto = output.clone();
    let report = tauri::async_runtime::spawn_blocking(move || {
        let mut last_pct: i64 = -1;
        filevault_core::decrypt_file(
            Path::new(&input),
            Path::new(&output),
            &password,
            overwrite,
            &mut |done, total| {
                let pct = done.saturating_mul(100).checked_div(total).unwrap_or(100) as i64;
                if pct != last_pct {
                    last_pct = pct;
                    let _ = app.emit("vault-progress", Progress { done, total });
                }
            },
        )
    })
    .await
    .map_err(|e| format!("io|{e}"))?
    .map_err(err_string)?;
    Ok(to_dto(report, output_for_dto))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            file_info,
            path_exists,
            encrypt,
            decrypt
        ])
        .run(tauri::generate_context!())
        .expect("error while running FileVault");
}
