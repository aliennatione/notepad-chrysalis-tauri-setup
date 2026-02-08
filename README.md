# Notepad++ Chrysalis Detector - Tauri Project

## Description
A cross-platform desktop application built with Tauri that detects the "Chrysalis" attack, also known as "Lotus Blossom 2025", targeting Notepad++ installations. It scans for vulnerable Notepad++ versions and specific Indicators of Compromise (IOCs) related to known malware.

## Key Features
*   **Vulnerability Detection:** Identifies Notepad++ installations vulnerable to the Chrysalis attack by checking the installed version against known advisories, specifically detecting versions older than v8.8.9.
*   **Malware Scan:** Scans suspicious system paths and Notepad++ installation directories (e.g., `AppData\Bluetooth`, `ProgramData\USOShared`) for known malware files like `log.dll`, `BluetoothService.exe`, and `update.exe` using SHA256 hash comparison.
*   **Risk Assessment:** Provides a clear risk level (Low, High, Critical) based on detected vulnerabilities and malware.
*   **Indicators of Compromise (IOCs):** Lists specific findings such as vulnerable Notepad++ versions or detected malware hashes.
*   **Cross-Platform:** Built using Tauri, supporting Windows, macOS, and Linux.
*   **User-Friendly Interface:** Features a complete UI with a dark theme for a consistent user experience.
*   **Automatic Updates:** Includes built-in auto-update functionality for easy maintenance.
*   **Customization Options:** Allows modification of update endpoints, application name, and the addition of new Indicators of Compromise.

## Technologies Used
*   **Tauri:** Framework for building cross-platform desktop applications.
*   **Rust:** Powers the backend logic for system scanning, Windows registry access, file system analysis, and SHA256 hashing (`serde`, `serde_json`, `sha2`, `tokio`, `winreg`, `windows` API).
*   **Node.js / npm:** Manages frontend dependencies and build scripts.
*   **HTML, CSS, JavaScript:** Used for the interactive frontend user interface.
*   **GitHub Actions:** Automates Continuous Integration/Continuous Deployment (CI/CD) processes and release builds across multiple platforms.

## Setup and Usage
To set up and run the project in development mode:

1.  **Clone/Extract Project:** Navigate into the project directory.
2.  **Install Dependencies:**
    ```bash
    npm install
    ```
3.  **Start Development Server:**
    ```bash
    npm run tauri dev
    ```
After these steps, the application's user interface will launch, allowing you to initiate a system scan for the Chrysalis attack.