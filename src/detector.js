const { invoke } = window.__TAURI__.tauri;

async function startRealScan() {
    try {
        document.getElementById('progressContainer').style.display = 'block';
        document.getElementById('results').classList.remove('hidden');
        
        // Progress simulation
        for (let i = 0; i < 4; i++) {
            document.getElementById('progressFill').style.width = `${(i + 1) * 25}%`;
            await sleep(500);
        }
        
        // Real Rust backend call
        const result = await invoke('scan_system');
        
        // Update UI with real data
        document.getElementById('versionInfo').textContent = result.version;
        document.getElementById('riskBadge').textContent = result.risk;
        document.getElementById('riskBadge').className = `risk-badge badge-${result.risk.toLowerCase()}`;
        
        // Populate IOCs
        const iocContainer = document.getElementById('iocResults');
        if (result.iocs.length > 0) {
            iocContainer.innerHTML = result.iocs.map(ioc => 
                `<div class="info-item" style="border-left-color: var(--color-danger);">
                    <div class="info-value" style="color: var(--color-danger);">${ioc}</div>
                </div>`
            ).join('');
        }
        
        document.getElementById('progressContainer').style.display = 'none';
        document.getElementById('results').scrollIntoView({ behavior: 'smooth' });
        
    } catch (error) {
        alert('Errore scansione: ' + error);
        console.error(error);
    }
}

function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

// Replace browser scan with Tauri scan
window.startScan = startRealScan;