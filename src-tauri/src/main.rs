#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use sha2::{Sha256, Digest};

#[cfg(target_os = "windows")]
use winreg::enums::*;
#[cfg(target_os = "windows")]
use winreg::RegKey;

#[derive(Serialize, Deserialize, Clone, Debug)]
struct ScanResult {
    version: String,
    risk: String,
    vulnerable: bool,
    iocs: Vec<String>,
    files_checked: usize,
}

#[tauri::command]
fn scan_system() -> Result<ScanResult, String> {
    let mut result = ScanResult {
        version: String::from("unknown"),
        risk: String::from("BASSO"),
        vulnerable: false,
        iocs: Vec::new(),
        files_checked: 0,
    };

    // 1. Registry scan (Windows only)
    #[cfg(target_os = "windows")]
    {
        match get_notepad_version() {
            Ok(version) => {
                result.version = version.clone();
                if compare_versions(&version, "8.8.9") < 0 {
                    result.vulnerable = true;
                    result.risk = String::from("ALTO");
                    result.iocs.push(format!("Versione vulnerabile: {}", version));
                }
            }
            Err(e) => {
                result.iocs.push(format!("Registry error: {}", e));
            }
        }
    }

    // 2. File system scan
    let known_malware: HashMap<&str, &str> = HashMap::from([
        ("log.dll", "3bdc4c0637591533f1d4198a72a33426c01f69bd2e15ceee547866f65e26b7ad"),
        ("BluetoothService.exe", "2da00de67720f5f13b17e9d985fe70f10f153da60c9ab1086fe58f069a156924"),
        ("update.exe", "a511be5164dc1122fb5a7daa3eef9467e43d8458425b15a640235796006590c9"),
    ]);

    let scan_paths = get_suspicious_paths();
    
    for path in scan_paths {
        if !path.exists() {
            continue;
        }

        if let Ok(entries) = fs::read_dir(&path) {
            for entry in entries.flatten() {
                if let Ok(file_type) = entry.file_type() {
                    if file_type.is_file() {
                        result.files_checked += 1;
                        
                        if let Some(filename) = entry.file_name().to_str() {
                            if filename.ends_with(".exe") || filename.ends_with(".dll") {
                                if let Ok(hash) = calculate_sha256(&entry.path()) {
                                    // Check against known malware hashes
                                    for (malware_name, malware_hash) in &known_malware {
                                        if filename.to_lowercase().contains(malware_name.to_lowercase().as_str()) 
                                           && hash == *malware_hash {
                                            result.risk = String::from("CRITICO");
                                            result.iocs.push(format!("🚨 MALWARE: {} (hash match)", filename));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(result)
}

#[cfg(target_os = "windows")]
fn get_notepad_version() -> Result<String, Box<dyn std::error::Error>> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    
    // Try multiple registry paths
    let paths = vec![
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Notepad++",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Notepad++",
    ];
    
    for path in paths {
        if let Ok(key) = hklm.open_subkey(path) {
            if let Ok(version) = key.get_value::<String, _>("DisplayVersion") {
                return Ok(version);
            }
        }
    }
    
    Err("Notepad++ not found in registry".into())
}

fn get_suspicious_paths() -> Vec<std::path::PathBuf> {
    let mut paths = Vec::new();
    
    // AppData\Bluetooth
    if let Some(appdata) = std::env::var_os("APPDATA") {
        paths.push(Path::new(&appdata).join("Bluetooth"));
    }
    
    // ProgramData\USOShared
    paths.push(Path::new("C:\\ProgramData\\USOShared").to_path_buf());
    
    // Notepad++ installation directories
    let program_files = vec![
        "C:\\Program Files\\Notepad++",
        "C:\\Program Files (x86)\\Notepad++",
    ];
    
    for pf in program_files {
        paths.push(Path::new(pf).to_path_buf());
    }
    
    paths
}

fn calculate_sha256(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(format!("{:x}", hasher.finalize()))
}

fn compare_versions(v1: &str, v2: &str) -> i32 {
    let parts1: Vec<i32> = v1.split('.').filter_map(|s| s.parse().ok()).collect();
    let parts2: Vec<i32> = v2.split('.').filter_map(|s| s.parse().ok()).collect();
    
    let max_len = parts1.len().max(parts2.len());
    
    for i in 0..max_len {
        let p1 = parts1.get(i).copied().unwrap_or(0);
        let p2 = parts2.get(i).copied().unwrap_or(0);
        
        if p1 > p2 { return 1; }
        if p1 < p2 { return -1; }
    }
    
    0
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![scan_system])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}