document.addEventListener('DOMContentLoaded', () => {
    // Only run on dashboard
    if (!document.getElementById('terminal-container')) return;
    if (window.__trivoxDashboardInitialized) return;
    window.__trivoxDashboardInitialized = true;

    window.currentPath = '';
    window.editor = null;

    // Initialize Ace Editor
    if (window.ace) {
        ace.config.set('basePath', '/static/vendor/');
        window.editor = ace.edit("code-editor");
        window.editor.session.setUseWorker(false);
        window.editor.setTheme("ace/theme/monokai");
        window.editor.session.setMode("ace/mode/python");
        window.editor.setOptions({
            fontSize: "14px",
            showPrintMargin: false,
            enableBasicAutocompletion: true,
            enableLiveAutocompletion: true
        });
    }

    // --- Terminal Setup ---
    const term = new Terminal({
        theme: {
            background: '#000000',
            foreground: '#e2e8f0',
            cursor: '#3b82f6'
        },
        fontFamily: '"Fira Code", monospace',
        fontSize: 14,
        convertEol: true
    });

    const fitAddon = new FitAddon.FitAddon();
    term.loadAddon(fitAddon);
    term.open(document.getElementById('terminal-container'));
    fitAddon.fit();

    window.addEventListener('resize', () => fitAddon.fit());

    window.lastSocketStatsAt = 0;

    window.withServerId = function (url) {
        if (!window.activeServerId) return url;
        const sep = url.includes('?') ? '&' : '?';
        return `${url}${sep}server_id=${encodeURIComponent(window.activeServerId)}`;
    };

    function updateStatBar(barEl, pct) {
        if (!barEl) return;
        const clamped = Math.max(0, Math.min(100, pct || 0));
        barEl.style.width = clamped.toFixed(1) + '%';
        barEl.classList.remove('high', 'critical');
        if (clamped >= 95) barEl.classList.add('critical');
        else if (clamped >= 80) barEl.classList.add('high');
    }

    function applyStatsUI(data) {
        if (!data) return;
        if (window.activeServerId && data.server_id && Number(data.server_id) !== Number(window.activeServerId)) {
            return;
        }
        const cpu = document.getElementById('stat-cpu');
        const mem = document.getElementById('stat-mem');
        const disk = document.getElementById('stat-disk');
        const cpuSub = document.getElementById('stat-cpu-sub');
        const memSub = document.getElementById('stat-mem-sub');
        const diskSub = document.getElementById('stat-disk-sub');
        const cpuBar = document.getElementById('stat-cpu-bar');
        const memBar = document.getElementById('stat-mem-bar');
        const diskBar = document.getElementById('stat-disk-bar');

        if (cpu && data.cpu !== undefined) cpu.innerText = data.cpu;
        if (mem && data.mem !== undefined) mem.innerText = data.mem;
        if (disk && data.disk !== undefined) disk.innerText = data.disk;

        const procs = data.proc_count !== undefined ? data.proc_count : 0;
        const procLabel = procs === 1 ? '1 proc' : `${procs} procs`;
        if (cpuSub && data.cpu_limit !== undefined) {
            cpuSub.innerText = `Limit: ${data.cpu_limit}% | ${procLabel}`;
        }
        if (memSub && data.mem_limit !== undefined) {
            memSub.innerText = `Limit: ${data.mem_limit} MB`;
        }
        if (diskSub && data.disk_limit !== undefined) {
            diskSub.innerText = `Limit: ${data.disk_limit} MB`;
        }

        if (data.cpu_val !== undefined && data.cpu_limit > 0) {
            updateStatBar(cpuBar, (data.cpu_val / data.cpu_limit) * 100);
        }
        if (data.mem_val !== undefined && data.mem_limit > 0) {
            updateStatBar(memBar, (data.mem_val / data.mem_limit) * 100);
        }
        if (data.disk_val !== undefined && data.disk_limit > 0) {
            updateStatBar(diskBar, (data.disk_val / data.disk_limit) * 100);
        }

        if (data.port) {
            window.currentUserPort = data.port;
            const activeBadge = document.getElementById('active-server-badge');
            if (activeBadge && window.activeServerName) {
                activeBadge.innerText = `${window.activeServerName} (:${data.port})`;
            }
        }
        if (data.status) {
            window.serverStatus = data.status;
            const dot = document.querySelector('.dot');
            const text = document.getElementById('status-text');
            if (dot && text) {
                dot.className = data.status === 'Running' ? 'dot running' : 'dot stopped';
                text.innerText = data.status;
            }
        }
        syncCloudflareBaseUrl(data.public_url);
        updateDashboardPublicLink(window.serverStatus, window.currentUserPort);
    }

    let statsFallbackTimer = null;
    let statusTimer = null;
    let navTimer = null;
    let stopAllPollers = false;

    function haltDashboardPollers(redirectUrl) {
        stopAllPollers = true;
        if (statsFallbackTimer) clearInterval(statsFallbackTimer);
        if (statusTimer) clearInterval(statusTimer);
        if (navTimer) clearInterval(navTimer);
        try { socket.disconnect(); } catch (_) { }
        if (redirectUrl) {
            window.location.replace(redirectUrl);
        }
    }

    function checkStaleResponse(res) {
        if (res.status === 401 || (res.redirected && res.url && res.url.includes('/login'))) {
            haltDashboardPollers('/login');
            return true;
        }
        if (res.status === 403 || res.status === 404) {
            haltDashboardPollers('/');
            return true;
        }
        return false;
    }
    window.checkStaleResponse = checkStaleResponse;

    window.fetchStats = function (fresh) {
        if (stopAllPollers) return;
        const url = window.withServerId(fresh ? '/api/stats?fresh=1' : '/api/stats');
        fetch(url)
            .then(res => {
                if (checkStaleResponse(res)) return null;
                return res.json();
            })
            .then(data => { if (data) applyStatsUI(data); })
            .catch(() => { });
    };

    // --- Socket.IO Setup ---
    const socket = io();
    socket.on('connect', () => {
        socket.emit('join', { server_id: window.activeServerId || null });
        term.write('\r\n\x1b[32m[SYSTEM] Connected to Server Console\x1b[0m\r\n');
    });

    socket.on('console_output', (msg) => {
        term.write(msg.data);
    });

    socket.on('stats', (data) => {
        window.lastSocketStatsAt = Date.now();
        applyStatsUI(data);
    });

    socket.on('disconnect', () => {
        term.write('\r\n\x1b[31m[SYSTEM] Disconnected from Server Console\x1b[0m\r\n');
    });

    // Immediate stats load + fallback polling if Socket.IO pauses/disconnects
    window.fetchStats(true);
    statsFallbackTimer = setInterval(() => {
        if (stopAllPollers || document.hidden) return;
        if (Date.now() - window.lastSocketStatsAt > 1800) {
            window.fetchStats(false);
        }
    }, 1500);

    // --- Server Controls ---
    const updateStatus = () => {
        if (stopAllPollers) return;
        fetch(window.withServerId('/api/status'))
            .then(res => {
                if (checkStaleResponse(res)) return null;
                return res.json();
            })
            .then(data => {
                if (!data) return;
                window.serverStatus = data.status || 'Stopped';
                if (data.port) window.currentUserPort = data.port;
                const dot = document.querySelector('.dot');
                const text = document.getElementById('status-text');
                if (data.status === 'Running') {
                    dot.className = 'dot running';
                    text.innerText = 'Running';
                } else {
                    dot.className = 'dot stopped';
                    text.innerText = 'Stopped';
                }
                syncCloudflareBaseUrl(data.public_url);
                updateDashboardPublicLink(window.serverStatus, window.currentUserPort);
                syncPowerButtonState();
            })
            .catch(() => { });
    };

    const syncServerCountNav = () => {
        if (stopAllPollers) return;
        fetch('/api/my_servers')
            .then(res => {
                if (checkStaleResponse(res)) return null;
                return res.json();
            })
            .then(data => {
                if (!data || data.server_count === undefined) return;
                window.userServerCount = data.server_count;
                const showMulti = data.server_count > 1;
                const navAll = document.getElementById('nav-all-servers');
                const topAll = document.getElementById('topbar-all-servers-btn');
                if (navAll) navAll.style.display = showMulti ? '' : 'none';
                if (topAll) topAll.style.display = showMulti ? '' : 'none';
            })
            .catch(() => { });
    };

    window.__trivoxPowerInFlight = false;
    const setPowerButtonsDisabled = (disabled) => {
        const startBtn = document.getElementById('btn-start');
        const restartBtn = document.getElementById('btn-restart');
        const stopBtn = document.getElementById('btn-stop');
        if (startBtn) startBtn.disabled = disabled || window.serverStatus === 'Running';
        if (restartBtn) restartBtn.disabled = disabled;
        if (stopBtn) stopBtn.disabled = disabled;
    };

    const syncPowerButtonState = () => {
        if (!window.__trivoxPowerInFlight) {
            setPowerButtonsDisabled(false);
        }
    };

    const triggerPowerAction = (endpoint, { requireStopped = false, alertOnError = true } = {}) => {
        if (window.__trivoxPowerInFlight) return;
        if (requireStopped && window.serverStatus === 'Running') {
            return;
        }
        window.__trivoxPowerInFlight = true;
        setPowerButtonsDisabled(true);
        fetch(window.withServerId(endpoint), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ server_id: window.activeServerId || null })
        })
            .then(res => {
                if (checkStaleResponse(res)) return null;
                return res.json();
            })
            .then(data => {
                if (!data) return;
                if (alertOnError && !data.success && data.message) alert(data.message);
                if (data.success && (endpoint === '/api/start' || endpoint === '/api/restart')) {
                    window.serverStatus = 'Running';
                } else if (endpoint === '/api/stop') {
                    window.serverStatus = window.initialServerStatus || 'Stopped';
                }
            })
            .catch(() => { })
            .finally(() => {
                window.__trivoxPowerInFlight = false;
                syncPowerButtonState();
                updateStatus();
                window.fetchStats(true);
            });
    };

    document.getElementById('btn-start').addEventListener('click', () => {
        triggerPowerAction('/api/start', { requireStopped: true, alertOnError: true });
    });
    document.getElementById('btn-restart').addEventListener('click', () => {
        triggerPowerAction('/api/restart', { alertOnError: true });
    });
    document.getElementById('btn-stop').addEventListener('click', () => {
        triggerPowerAction('/api/stop', { alertOnError: false });
    });

    statusTimer = setInterval(() => { if (!document.hidden) updateStatus(); }, 5000);
    navTimer = setInterval(() => { if (!document.hidden) syncServerCountNav(); }, 6000);
    document.addEventListener('visibilitychange', () => {
        if (!document.hidden && !stopAllPollers) {
            updateStatus();
            syncServerCountNav();
            window.fetchStats(true);
        }
    });
    updateStatus();

    // --- File Manager ---
    loadFiles();
    initUploadDropzone();

    // --- Startup Settings ---
    loadStartupSettings();
    document.getElementById('startup-file')?.addEventListener('input', updateCommandPreview);
    document.getElementById('startup-port')?.addEventListener('input', updateCommandPreview);
});

window.availableRuntimeFiles = { python: [], nodejs: [], html: [], php: [], go: [], ruby: [], java: [], dotnet: [] };
window.runtimeSpecs = {};
window.installedRuntimes = {};
window.runtimeLocked = false;
window.lockedRuntimeType = 'python';
window.serverStatus = window.initialServerStatus || 'Stopped';
window.currentUserPort = window.assignedHostPort || null;

function syncCloudflareBaseUrl(publicUrl) {
    if (publicUrl && publicUrl.includes('/web/')) {
        window.cloudflareBaseUrl = publicUrl.split('/web/')[0];
    }
}

function buildPublicWebsiteUrls(port) {
    port = Number(port);
    if (!Number.isInteger(port) || port < 1024 || port > 65535 || port === 8080) return { displayUrl: '', hrefUrl: '#' };
    const baseUrl = window.cloudflareBaseUrl || window.location.origin;
    const displayUrl = `${baseUrl.replace(/\/$/, '')}/web/${port}/`;
    const hrefUrl = displayUrl;
    return { displayUrl, hrefUrl };
}

function updateDashboardPublicLink(status, port) {
    const portBadge = document.getElementById('aws-assigned-port');
    if (portBadge && port) portBadge.textContent = String(port);
    const linkEl = document.getElementById('dashboard-public-link');
    const openBtn = document.getElementById('dashboard-public-open-btn');
    const badgeEl = document.getElementById('dashboard-public-badge');
    const hintEl = document.getElementById('dashboard-public-hint');
    if (!linkEl) return;

    const effectivePort = port || window.currentUserPort || document.getElementById('display-port')?.innerText?.trim();
    const isRunning = (status || window.serverStatus) === 'Running';
    const { displayUrl, hrefUrl } = buildPublicWebsiteUrls(effectivePort && effectivePort !== '-' ? effectivePort : null);

    if (displayUrl) {
        linkEl.innerText = displayUrl;
    }

    if (isRunning && displayUrl) {
        linkEl.href = hrefUrl;
        linkEl.classList.remove('disabled');
        if (openBtn) {
            openBtn.href = hrefUrl;
            openBtn.classList.remove('disabled', 'btn-secondary');
            openBtn.classList.add('btn-success');
        }
        if (badgeEl) {
            badgeEl.className = 'badge badge-success';
            badgeEl.innerText = 'Online (Running)';
        }
        if (hintEl) {
            hintEl.innerText = 'Your website is running! Click the link to open it in a new tab.';
        }
    } else {
        linkEl.href = '#';
        linkEl.classList.add('disabled');
        if (openBtn) {
            openBtn.href = '#';
            openBtn.classList.remove('btn-success');
            openBtn.classList.add('btn-secondary', 'disabled');
        }
        if (badgeEl) {
            badgeEl.className = 'badge badge-danger';
            badgeEl.innerText = 'Offline (Stopped)';
        }
        if (hintEl) {
            hintEl.innerText = 'Start your server console to run your website on this public link.';
        }
    }
}

function handlePublicLinkClick(e) {
    if (window.serverStatus !== 'Running') {
        if (e) e.preventDefault();
        alert('Server is stopped. Start your server console first to access the public website.');
        return false;
    }
    return true;
}

function copyPublicLink() {
    const port = window.currentUserPort || document.getElementById('display-port')?.innerText?.trim();
    const { displayUrl } = buildPublicWebsiteUrls(port && port !== '-' ? port : null);
    if (!displayUrl) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(displayUrl).then(() => alert('Copied: ' + displayUrl))
            .catch(() => prompt('Copy Cloudflare Link:', displayUrl));
    } else {
        prompt('Public Website Link:', displayUrl);
    }
}

const DEFAULT_PYTHON_CMD = 'if [[ -d .git ]] && [[ "0" == "1" ]]; then git pull; fi; if [[ ! -z "" ]]; then pip install -U --prefix .local ; fi; if [[ -f /home/container/requirements.txt ]]; then pip install -U --prefix .local -r requirements.txt; fi; /usr/local/bin/python /home/container/main.py';
const DEFAULT_NODE_CMD = 'if [[ -f package.json ]]; then npm install; fi; node index.js';

function showStartupMessage(message, type) {
    const msgBox = document.getElementById('startup-message');
    if (!msgBox) return;
    if (!message) {
        msgBox.style.display = 'none';
        msgBox.innerText = '';
        msgBox.className = '';
        return;
    }
    msgBox.style.display = 'block';
    msgBox.className = type === 'success' ? 'alert-success' : 'alert-error';
    msgBox.innerText = message;
}

function populateStartupFileSelect(runtimeType, currentFile) {
    const select = document.getElementById('startup-file-select');
    if (!select) return;
    const files = (window.availableRuntimeFiles && window.availableRuntimeFiles[runtimeType]) || [];
    select.innerHTML = '<option value="">-- Select detected file or type below --</option>';
    files.forEach(f => {
        const opt = document.createElement('option');
        opt.value = f;
        opt.textContent = f;
        if (currentFile && f === currentFile) opt.selected = true;
        select.appendChild(opt);
    });
}

function onStartupFileSelected(val) {
    if (val) {
        const input = document.getElementById('startup-file');
        if (input) input.value = val;
        updateCommandPreview();
    }
}

function getRuntimeSpec(rt) {
    if (window.runtimeSpecs && window.runtimeSpecs[rt]) return window.runtimeSpecs[rt];
    const fallbacks = {
        python: { label: 'Python', extensions: ['.py'], default_file: 'main.py', preferred_files: ['main.py', 'app.py', 'server.py'], req_file: 'requirements.txt', default_cmd: DEFAULT_PYTHON_CMD, show_packages: true, show_cmd: true, file_label: 'Main Python File', file_help: 'The entry point of your Python application.', req_label: 'Requirements File', req_help: 'File containing pip dependencies.', extra_label: 'Additional PY Modules', extra_placeholder: 'flask requests discord.py', extra_help: 'Space-separated list of pip packages.', install_hint: '' },
        nodejs: { label: 'Node.js', extensions: ['.js', '.mjs', '.cjs'], default_file: 'index.js', preferred_files: ['server.js', 'index.js', 'app.js'], req_file: 'package.json', default_cmd: DEFAULT_NODE_CMD, show_packages: true, show_cmd: true, file_label: 'Main Node.js File', file_help: 'The main JavaScript file to run your Node.js website or app.', req_label: 'Package File (package.json)', req_help: 'Node.js dependencies file (optional).', extra_label: 'Additional NPM Packages', extra_placeholder: 'express socket.io', extra_help: 'Space-separated list of npm packages to install.', install_hint: '' },
        html: { label: 'HTML', extensions: ['.html', '.htm'], default_file: 'index.html', preferred_files: ['index.html', 'home.html'], req_file: '', default_cmd: '', show_packages: false, show_cmd: false, file_label: 'Main HTML File', file_help: 'Select or enter the main HTML file to serve as your static website home page.', req_label: '', req_help: '', extra_label: '', extra_placeholder: '', extra_help: '', install_hint: '' }
    };
    return fallbacks[rt] || { label: rt.toUpperCase(), extensions: [], default_file: '', preferred_files: [], req_file: '', default_cmd: '', show_packages: true, show_cmd: true, file_label: 'Main Entry File', file_help: '', req_label: 'Dependency File', req_help: '', extra_label: 'Extra Packages', extra_placeholder: '', extra_help: '', install_hint: '' };
}

function updateCommandPreview() {
    const runtimeType = (document.getElementById('runtime-type')?.value || 'python').toLowerCase();
    const spec = getRuntimeSpec(runtimeType);
    const fileVal = (document.getElementById('startup-file')?.value || '').trim() || spec.default_file || 'main.py';
    const portVal = (document.getElementById('startup-port')?.value || '').trim() || '-';
    const displayCmd = document.getElementById('display-command');
    const displayRuntime = document.getElementById('display-runtime');
    const websiteRow = document.getElementById('website-url-row');
    const websiteLink = document.getElementById('display-website-url');
    const publicLink = document.getElementById('display-public-url');

    if (displayRuntime) displayRuntime.innerText = spec.label || runtimeType.toUpperCase();

    const cmdFormatters = {
        nodejs: (f, p) => `node ${f} (PORT=${p})`,
        html: (f, p) => `Serve HTML: ${f} (http://localhost:${p})`,
        php: (f, p) => `php -S 0.0.0.0:${p} (${f})`,
        go: (f, p) => `go run ${f} (PORT=${p})`,
        ruby: (f, p) => `ruby ${f} (PORT=${p})`,
        java: (f, p) => f.toLowerCase().endsWith('.jar') ? `java -jar ${f} (PORT=${p})` : `java ${f} (PORT=${p})`,
        dotnet: (f, p) => `dotnet run ${f} (http://0.0.0.0:${p})`,
        python: (f) => `python ${f}`
    };

    if (displayCmd) {
        const formatter = cmdFormatters[runtimeType] || cmdFormatters.python;
        displayCmd.innerText = formatter(fileVal, portVal);
    }

    if (websiteRow && websiteLink) {
        if (portVal !== '-') {
            const { displayUrl, hrefUrl } = buildPublicWebsiteUrls(portVal);
            websiteLink.innerText = `127.0.0.1:${portVal}`;
            if (publicLink) {
                publicLink.href = hrefUrl;
                publicLink.innerText = displayUrl;
            }
            websiteRow.style.display = 'block';
        } else {
            websiteRow.style.display = 'none';
        }
    }
}

function applyRuntimeUI(runtimeType, isUserSwitch) {
    const knownKeys = Object.keys(window.runtimeSpecs || {});
    const validKeys = knownKeys.length ? knownKeys : ['python', 'nodejs', 'html', 'php', 'go', 'ruby', 'java', 'dotnet'];
    const rt = validKeys.includes(runtimeType) ? runtimeType : 'python';
    const spec = getRuntimeSpec(rt);
    const hiddenInput = document.getElementById('runtime-type');
    if (hiddenInput) hiddenInput.value = rt;

    document.querySelectorAll('.runtime-option-btn').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.runtime === rt);
    });

    const availNotice = document.getElementById('runtime-availability-notice');
    if (availNotice) {
        if (window.installedRuntimes && Object.prototype.hasOwnProperty.call(window.installedRuntimes, rt)) {
            if (window.installedRuntimes[rt]) {
                availNotice.style.display = 'block';
                availNotice.style.color = '#34d399';
                availNotice.innerHTML = `<i class="fa-solid fa-circle-check"></i> ${spec.label} runtime is installed and ready on host.`;
            } else {
                availNotice.style.display = 'block';
                availNotice.style.color = '#fbbf24';
                const hint = spec.install_hint ? ` ${spec.install_hint}` : '';
                availNotice.innerHTML = `<i class="fa-solid fa-triangle-exclamation"></i> ${spec.label} runtime is not detected on this host.${hint}`;
            }
        } else {
            availNotice.style.display = 'none';
        }
    }

    const fileInput = document.getElementById('startup-file');
    const fileLabel = document.getElementById('startup-file-label');
    const fileHelp = document.getElementById('startup-file-help');
    const packagesRow = document.getElementById('group-packages-row');
    const reqGroup = document.getElementById('group-requirements');
    const reqLabel = document.getElementById('requirements-file-label');
    const reqInput = document.getElementById('requirements-file');
    const reqHelp = document.getElementById('requirements-file-help');
    const extraGroup = document.getElementById('group-extra-packages');
    const extraLabel = document.getElementById('extra-packages-label');
    const extraInput = document.getElementById('extra-packages');
    const extraHelp = document.getElementById('extra-packages-help');
    const cmdGroup = document.getElementById('group-startup-command');
    const cmdInput = document.getElementById('startup-command');

    if (isUserSwitch && fileInput) {
        const cur = fileInput.value.trim().toLowerCase();
        const exts = spec.extensions || [];
        if (exts.length && !exts.some(ext => cur.endsWith(ext))) {
            const detected = (window.availableRuntimeFiles && window.availableRuntimeFiles[rt]) || [];
            const prefs = (spec.preferred_files || []).map(p => p.toLowerCase());
            const preferred = detected.find(f => prefs.includes(f.toLowerCase())) || detected[0] || spec.default_file || '';
            fileInput.value = preferred;
        }
    }

    if (fileLabel) fileLabel.innerText = spec.file_label || 'Main Entry File';
    if (fileInput) fileInput.placeholder = spec.default_file || '';
    if (fileHelp) fileHelp.innerText = spec.file_help || '';

    const showPackages = Boolean(spec.show_packages);
    const showCmd = Boolean(spec.show_cmd);
    if (packagesRow) packagesRow.style.display = showPackages ? '' : 'none';
    if (reqGroup) reqGroup.style.display = showPackages ? 'block' : 'none';
    if (extraGroup) extraGroup.style.display = showPackages ? 'block' : 'none';
    if (cmdGroup) cmdGroup.style.display = showCmd ? 'block' : 'none';

    const knownDefaultReqs = new Set(
        Object.values(window.runtimeSpecs || {}).map(s => s.req_file).filter(Boolean).concat(['requirements.txt', 'package.json'])
    );
    if (showPackages) {
        if (reqLabel) reqLabel.innerText = spec.req_label || 'Dependency File';
        if (reqInput) {
            reqInput.placeholder = spec.req_file || '';
            if (isUserSwitch && (!reqInput.value.trim() || knownDefaultReqs.has(reqInput.value.trim()))) {
                reqInput.value = spec.req_file || '';
            }
        }
        if (reqHelp) reqHelp.innerText = spec.req_help || '';
        if (extraLabel) extraLabel.innerText = spec.extra_label || 'Additional Packages';
        if (extraInput) extraInput.placeholder = spec.extra_placeholder || '';
        if (extraHelp) extraHelp.innerText = spec.extra_help || '';
    } else if (isUserSwitch && reqInput) {
        reqInput.value = spec.req_file || '';
    }

    if (isUserSwitch && cmdInput) {
        const curCmd = cmdInput.value.trim();
        const knownDefaultCmds = new Set(
            Object.values(window.runtimeSpecs || {}).map(s => (s.default_cmd || '').trim()).filter(Boolean).concat([DEFAULT_PYTHON_CMD, DEFAULT_NODE_CMD])
        );
        if (!showCmd) {
            cmdInput.value = '';
        } else if (!curCmd || knownDefaultCmds.has(curCmd) || curCmd.startsWith('if [[ -f package.json ]]; then npm install; fi; node ')) {
            cmdInput.value = spec.default_cmd || '';
        }
    }

    populateStartupFileSelect(rt, fileInput ? fileInput.value.trim() : '');
    updateCommandPreview();
}

function applyRuntimeLockUI() {
    const locked = Boolean(window.runtimeLocked);
    const lockBadge = document.getElementById('display-runtime-lock');
    const lockNotice = document.getElementById('runtime-lock-notice');

    if (lockBadge) lockBadge.style.display = locked ? 'inline-block' : 'none';
    if (lockNotice) lockNotice.style.display = locked ? 'block' : 'none';

    document.querySelectorAll('.runtime-option-btn').forEach(btn => {
        btn.disabled = locked;
        btn.classList.toggle('locked', locked);
    });
}

function selectRuntime(runtimeType) {
    if (window.runtimeLocked) {
        const msg = 'Your runtime option is locked by admin. You cannot change it.';
        showStartupMessage(msg, 'error');
        alert(msg);
        return;
    }
    applyRuntimeUI(runtimeType, true);
    const label = getRuntimeSpec(runtimeType).label || runtimeType.toUpperCase();
    showStartupMessage(`Switched runtime to ${label}. Click "Save Settings" to apply.`, 'success');
}

function loadStartupSettings() {
    fetch(window.withServerId('/api/startup'))
        .then(res => {
            if (window.checkStaleResponse && window.checkStaleResponse(res)) return null;
            if (!res.ok) return null;
            return res.json();
        })
        .then(data => {
            if (!data || !data.runtime_type) return;
            if (data.runtime_specs) {
                window.runtimeSpecs = data.runtime_specs;
            }
            if (data.installed_runtimes) {
                window.installedRuntimes = data.installed_runtimes;
            }
            if (data.available_files) {
                window.availableRuntimeFiles = data.available_files;
            }
            const startupFile = document.getElementById('startup-file');
            const requirementsFile = document.getElementById('requirements-file');
            const extraPackages = document.getElementById('extra-packages');
            const startupPort = document.getElementById('startup-port');
            const displayPort = document.getElementById('display-port');
            const startupCommand = document.getElementById('startup-command');
            const runtimeType = data.runtime_type || 'python';
            const spec = getRuntimeSpec(runtimeType);

            window.runtimeLocked = Boolean(data.runtime_locked);
            window.lockedRuntimeType = runtimeType;

            if (startupFile) startupFile.value = data.startup_file;
            if (requirementsFile) {
                requirementsFile.value = (data.requirements_file !== undefined && data.requirements_file !== null)
                    ? data.requirements_file
                    : (spec.req_file || '');
            }
            if (extraPackages) extraPackages.value = data.extra_packages || '';
            if (startupPort && data.port !== undefined && data.port !== null) {
                startupPort.value = data.port;
                window.currentUserPort = data.port;
            }
            if (displayPort && data.port !== undefined && data.port !== null) displayPort.innerText = data.port;
            if (startupCommand) startupCommand.value = data.startup_command || '';

            applyRuntimeUI(runtimeType, false);
            applyRuntimeLockUI();
            syncCloudflareBaseUrl(data.public_url);
            updateDashboardPublicLink(window.serverStatus, window.currentUserPort);
        });
}

function autoAssignFreePort() {
    fetch(window.withServerId('/api/startup/free_port'))
        .then(res => res.json())
        .then(data => {
            if (data.success && data.port) {
                const startupPort = document.getElementById('startup-port');
                if (startupPort) startupPort.value = data.port;
                updateCommandPreview();
                showStartupMessage(`Suggested free port ${data.port}. Click "Save Settings" to apply.`, 'success');
            } else {
                showStartupMessage(data.message || 'Could not find a free port.', 'error');
            }
        });
}

function resetStartupCommand() {
    const rt = (document.getElementById('runtime-type')?.value || 'python').toLowerCase();
    const spec = getRuntimeSpec(rt);
    const cmdInput = document.getElementById('startup-command');
    if (!cmdInput) return;
    cmdInput.value = spec.default_cmd || '';
}

function saveStartupSettings() {
    const runtimeType = window.runtimeLocked
        ? window.lockedRuntimeType
        : (document.getElementById('runtime-type')?.value || 'python').toLowerCase();
    const startupFile = document.getElementById('startup-file').value.trim();
    const requirementsFile = document.getElementById('requirements-file').value.trim();
    const extraPackages = document.getElementById('extra-packages').value;
    const startupPortInput = document.getElementById('startup-port');
    const startupPort = startupPortInput ? startupPortInput.value.trim() : '';
    const startupCommand = document.getElementById('startup-command').value;

    fetch(window.withServerId('/api/startup'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            server_id: window.activeServerId || null,
            runtime_type: runtimeType,
            startup_file: startupFile,
            requirements_file: requirementsFile,
            extra_packages: extraPackages,
            port: startupPort,
            startup_command: startupCommand
        })
    }).then(res => res.json()).then(data => {
        if (data.success) {
            syncCloudflareBaseUrl(data.public_url);
            if (data.port) {
                window.currentUserPort = data.port;
                updateDashboardPublicLink(window.serverStatus, data.port);
            }
            showStartupMessage(data.message || 'Settings saved successfully!', 'success');
            alert(data.message || 'Settings saved successfully');
            loadStartupSettings();
        } else {
            const errMsg = data.message || 'Failed to save settings. Please change the port number.';
            showStartupMessage(errMsg, 'error');
            if (startupPortInput && data.port) {
                startupPortInput.value = data.port;
            }
            alert(errMsg);
        }
    });
}

// --- Tab Switching ---
function switchTab(tab, e) {
    document.querySelectorAll('.tab-content').forEach(e => e.style.display = 'none');
    document.querySelectorAll('.nav-item').forEach(e => e.classList.remove('active'));

    const targetTab = document.getElementById('tab-' + tab);
    if (targetTab) targetTab.style.display = 'block';
    if (tab === 'startup') loadStartupSettings();

    // Update sidebar highlight
    document.querySelectorAll('.nav-item').forEach(item => {
        if (item.getAttribute('onclick') && item.getAttribute('onclick').includes(`switchTab('${tab}'`)) {
            item.classList.add('active');
        }
    });

    // Safely handle event object
    const eventObj = e || (typeof event !== 'undefined' ? event : null);
    if (eventObj && eventObj.currentTarget && eventObj.currentTarget.classList) {
        eventObj.currentTarget.classList.add('active');
    }
}

// --- File Manager Logic ---
function formatBytes(bytes) {
    if (bytes == 0) return '0 Bytes';
    var k = 1024, dm = 2, sizes = ['Bytes', 'KB', 'MB', 'GB', 'TB'], i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + ' ' + sizes[i];
}

function formatDate(timestamp) {
    return new Date(timestamp * 1000).toLocaleString();
}

function fileNotice(text, error = false) {
    const status = document.getElementById('file-status');
    status.hidden = !text;
    status.textContent = text;
    status.classList.toggle('error', error);
}

async function folderContents(path) {
    const res = await fetch(window.withServerId('/api/files?path=' + encodeURIComponent(path)));
    if (res.status === 401 || res.redirected) window.checkStaleResponse?.(res);
    const data = await res.json();
    if (!res.ok || !Array.isArray(data.files)) throw new Error(data.message || data.error || 'Cannot read folder.');
    return data;
}

let lastDirectoryRequest = 0;
function loadFiles(path = window.currentPath || '') {
    const id = ++lastDirectoryRequest;
    return folderContents(path)
        .then(data => {
            if (id !== lastDirectoryRequest) return;
            window.currentPath = path;
            const tbody = document.getElementById('file-list');
            if (!tbody) return;
            tbody.innerHTML = '';

            // Render Breadcrumbs
            renderBreadcrumbs(data.current_path);

            data.files.forEach(f => {
                const tr = document.createElement('tr');
                const box = document.createElement('input');
                box.type = 'checkbox'; box.className = 'file-cb'; box.value = f.name;
                box.setAttribute('aria-label', 'Select ' + f.name);
                box.addEventListener('change', syncSelection);
                tr.insertCell().append(box);
                const label = document.createElement(f.is_dir ? 'button' : 'span');
                const icon = document.createElement('i');
                icon.className = f.is_dir ? 'fa-solid fa-folder text-warning' : 'fa-solid fa-file text-info';
                label.append(icon, ' ' + f.name);
                const openDir = () => changeDir([path, f.name].filter(Boolean).join('/'));
                if (f.is_dir) {
                    label.type = 'button';
                    label.className = 'file-name clickable';
                    label.addEventListener('click', openDir);
                }
                tr.insertCell().append(label);
                tr.insertCell().textContent = f.is_dir ? '-' : formatBytes(f.size);
                tr.insertCell().textContent = formatDate(f.modified);
                const actions = tr.insertCell(); actions.className = 'actions';
                function action(title, color, symbol, handle, href) {
                    const el = document.createElement(href ? 'a' : 'button');
                    el.title = title; el.className = 'btn btn-sm btn-' + color;
                    const img = document.createElement('i'); img.className = 'fa-solid fa-' + symbol;
                    el.append(img);
                    if (title === 'Move' || title === 'Unzip') el.append(' ' + title);
                    if (href) el.href = href;
                    else { el.type = 'button'; el.addEventListener('click', handle); }
                    actions.append(el, ' ');
                }
                if (f.is_dir) action('Open', 'primary', 'folder-open', openDir);
                else {
                    if (/\.zip$/i.test(f.name)) action('Unzip', 'success', 'box-open', () => unzipFile(f.name));
                    const url = '/api/download/' + encodeURIComponent(f.name) + '?path=' + encodeURIComponent(path);
                    action('Download', 'primary', 'download', null, window.withServerId(url));
                    if (!f.name.endsWith('.exe')) action('Edit', 'info', 'pen-to-square', () => openFile(f.name));
                }
                action('Move', 'secondary', 'folder-open', () => openMoveDialog([f.name]));
                action('Rename', 'warning', 'pen', () => renameFile(f.name));
                action('Delete', 'danger', 'trash', () => deleteFile(f.name));
                tbody.appendChild(tr);
            });
            syncSelection();
            if (window.fetchStats) window.fetchStats(true);
        })
        .catch(err => {
            if (id === lastDirectoryRequest) fileNotice(err.message, true);
        });
}

function renderBreadcrumbs(path, container = document.getElementById('file-breadcrumbs'), navigate = changeDir) {
    if (!container) return;

    container.replaceChildren();
    function crumb(text, destination) {
        const el = document.createElement('button');
        el.type = 'button';
        el.className = 'breadcrumb-item';
        el.textContent = text;
        el.addEventListener('click', () => navigate(destination));
        container.append(el);
    }
    crumb('/home/container', '');
    let current = '';
    for (const part of (path || '').split('/').filter(Boolean)) {
        current = current ? current + '/' + part : part;
        container.append(' / ');
        crumb(part, current);
    }
    if (navigate !== changeDir) return;
    const uploadTargetEl = document.getElementById('upload-target-path');
    if (uploadTargetEl) {
        uploadTargetEl.innerText = path ? `/home/container/${path.replace(/^\/+|\/+$/g, '')}/` : '/home/container/';
    }
}

function changeDir(newDir) {
    fileNotice('');
    return loadFiles(newDir.replace(/^\/+/, ''));
}

function getAceEditorMode(filename) {
    const lower = (filename || '').toLowerCase();
    const extModes = {
        '.py': 'ace/mode/python',
        '.js': 'ace/mode/javascript',
        '.mjs': 'ace/mode/javascript',
        '.cjs': 'ace/mode/javascript',
        '.json': 'ace/mode/json',
        '.html': 'ace/mode/html',
        '.htm': 'ace/mode/html',
        '.css': 'ace/mode/css',
        '.php': 'ace/mode/php',
        '.go': 'ace/mode/golang',
        '.rb': 'ace/mode/ruby',
        '.ru': 'ace/mode/ruby',
        '.java': 'ace/mode/java',
        '.cs': 'ace/mode/csharp',
        '.csproj': 'ace/mode/xml',
        '.xml': 'ace/mode/xml',
        '.yaml': 'ace/mode/yaml',
        '.yml': 'ace/mode/yaml',
        '.sh': 'ace/mode/sh',
        '.md': 'ace/mode/markdown',
        '.sql': 'ace/mode/sql'
    };
    const match = Object.keys(extModes).find(ext => lower.endsWith(ext));
    return match ? extModes[match] : null;
}

function openFile(filename) {
    const path = window.currentPath || '';
    fetch(window.withServerId(`/api/read_file?filename=${encodeURIComponent(filename)}&path=${encodeURIComponent(path)}`))
        .then(res => res.json())
        .then(data => {
            if (data.error) {
                alert(data.error);
                return;
            }

            document.getElementById('editor-filename-display').innerText = `Editing: ${filename}`;
            window.editingFile = filename;

            switchTab('editor');

            const mode = getAceEditorMode(filename);

            if (mode && window.editor) {
                document.getElementById('code-editor').style.display = 'block';
                document.getElementById('text-editor').style.display = 'none';

                window.editor.session.setMode(mode);
                window.editor.setValue(data.content, -1);
                // Resize editor to fit container
                setTimeout(() => window.editor.resize(), 100);
            } else {
                document.getElementById('code-editor').style.display = 'none';
                document.getElementById('text-editor').style.display = 'block';
                document.getElementById('text-editor').value = data.content;
            }
        });
}

function closeEditor() {
    switchTab('files');
}

function saveFile() {
    const filename = window.editingFile;
    const path = window.currentPath || '';
    let content = '';

    const isCode = Boolean(getAceEditorMode(filename));
    if (isCode && window.editor) {
        content = window.editor.getValue();
    } else {
        content = document.getElementById('text-editor').value;
    }

    fetch(window.withServerId('/api/write_file'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ server_id: window.activeServerId || null, filename, path, content })
    })
        .then(res => res.json())
        .then(data => {
            if (data.success) {
                alert('File saved successfully!');
                // Optional: close editor on save or keep open?
                // closeEditor();
                loadFiles();
            } else {
                alert('Save failed: ' + data.error);
            }
        });
}

function toggleSelectAll() {
    const isChecked = document.getElementById('select-all').checked;
    document.querySelectorAll('.file-cb').forEach(cb => cb.checked = isChecked);
    syncSelection();
}

function selectedNames() {
    return Array.from(document.querySelectorAll('.file-cb:checked'), box => box.value);
}

function syncSelection() {
    const total = document.querySelectorAll('.file-cb').length;
    const count = selectedNames().length;
    const all = document.getElementById('select-all');
    all.disabled = !total;
    all.checked = total > 0 && count === total;
    all.indeterminate = count > 0 && count < total;
    document.getElementById('move-selected').disabled = !count;
    document.getElementById('move-count').textContent = count ? ' (' + count + ')' : '';
}

async function fileAction(endpoint, payload) {
    const response = await fetch(window.withServerId(endpoint), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...payload, server_id: window.activeServerId || null })
    });
    const data = await response.json();
    if (response.status === 409 && data.can_replace && !payload.overwrite) {
        if (!confirm(data.message + '\nReplace the existing files?')) return null;
        return fileAction(endpoint, { ...payload, overwrite: true });
    }
    if (!response.ok || !data.success) throw new Error(data.message || data.error || 'File operation failed.');
    return data;
}

function openCreateDialog() {
    const dialog = document.getElementById('create-dialog');
    const form = document.getElementById('create-form');
    const options = document.getElementById('create-options');
    const input = document.getElementById('create-name');
    const submit = form.querySelector('[type=submit]');
    const cancel = document.getElementById('create-cancel');
    const error = document.getElementById('create-error');
    const path = window.currentPath || '';
    let kind;
    document.getElementById('create-path').textContent = '/home/container/' + path;
    document.getElementById('create-title').textContent = 'Create in this folder';
    document.getElementById('create-hint').textContent = error.textContent = '';
    options.hidden = submit.disabled = cancel.disabled = false;
    input.hidden = submit.parentElement.hidden = true;
    input.value = '';
    options.querySelectorAll('button').forEach(button => {
        button.onclick = () => {
            kind = button.dataset.kind;
            document.getElementById('create-title').textContent = 'New ' + kind;
            input.placeholder = kind === 'file' ? 'notes or index.html' : 'Folder name';
            document.getElementById('create-hint').textContent = kind === 'file'
                ? 'Names without a dot get .txt automatically.' : '';
            options.hidden = true;
            input.hidden = submit.parentElement.hidden = false;
            input.focus();
        };
    });
    cancel.onclick = () => dialog.close();
    dialog.oncancel = event => { if (submit.disabled) event.preventDefault(); };
    form.onsubmit = async event => {
        event.preventDefault();
        if (!kind || submit.disabled) return;
        submit.disabled = cancel.disabled = input.readOnly = true;
        error.textContent = '';
        try {
            const result = await fileAction('/api/create', { path, kind, name: input.value });
            dialog.close();
            await changeDir(path);
            if (window.currentPath === path) fileNotice('Created ' + result.name);
        } catch (err) {
            error.textContent = err.message;
            input.focus();
        } finally {
            submit.disabled = cancel.disabled = input.readOnly = false;
        }
    };
    dialog.showModal();
}

function openMoveDialog(names = selectedNames()) {
    const dialog = document.getElementById('move-dialog');
    if (!names.length || dialog.open) return;
    const source = window.currentPath || '';
    const selected = new Set(names);
    const folders = document.getElementById('move-folders');
    const message = document.getElementById('move-message');
    const up = document.getElementById('move-up');
    const root = document.getElementById('move-root');
    const submit = document.getElementById('move-confirm');
    const cancel = document.getElementById('move-cancel');
    let destination = source;
    let request = 0;
    let moving = false;

    async function browse(path) {
        if (moving) return;
        const id = ++request;
        destination = path;
        submit.disabled = true;
        up.disabled = root.disabled = !path;
        folders.replaceChildren();
        message.classList.remove('error');
        message.textContent = 'Loading folders…';
        renderBreadcrumbs(path, document.getElementById('move-path'), browse);
        try {
            const data = await folderContents(path);
            if (!dialog.open || id !== request) return;
            for (const item of data.files) {
                if (!item.is_dir || (path === source && selected.has(item.name))) continue;
                const button = document.createElement('button');
                button.type = 'button';
                button.textContent = item.name;
                button.onclick = () => browse([path, item.name].filter(Boolean).join('/'));
                folders.append(button);
            }
            if (!folders.childElementCount) {
                const empty = document.createElement('p');
                empty.textContent = 'No available subfolders';
                folders.append(empty);
            }
            const conflict = data.files.find(item => selected.has(item.name));
            if (path === source) {
                message.textContent = 'Choose a different folder.';
            } else if (conflict) {
                message.classList.add('error');
                message.textContent = 'Already here — ' + conflict.name + '. Choose another folder.';
            } else {
                message.textContent = 'Ready to move ' + names.length + (names.length === 1 ? ' item.' : ' items.');
                submit.disabled = false;
            }
        } catch (error) {
            if (id !== request) return;
            message.classList.add('error');
            message.textContent = error.message;
        }
    }

    document.getElementById('move-summary').textContent = names.join(', ');
    up.onclick = () => browse(destination.split('/').slice(0, -1).join('/'));
    root.onclick = () => browse('');
    cancel.disabled = false;
    cancel.onclick = () => dialog.close();
    dialog.onclose = () => { request++; };
    dialog.oncancel = event => { if (moving) event.preventDefault(); };
    submit.onclick = async () => {
        if (moving || submit.disabled) return;
        moving = submit.disabled = cancel.disabled = true;
        message.textContent = 'Moving…';
        try {
            await fileAction('/api/move', { path: source, destination, filenames: names });
            dialog.close();
            await changeDir(destination);
            if (window.currentPath === destination) {
                fileNotice('Moved ' + names.length + (names.length === 1 ? ' item' : ' items') +
                    ' to /home/container/' + destination);
            }
        } catch (error) {
            moving = submit.disabled = cancel.disabled = false;
            message.classList.add('error');
            message.textContent = error.message;
        }
    };
    dialog.showModal();
    browse(source);
}

function toggleUploadDropzone() {
    const panel = document.getElementById('upload-dropzone-panel');
    if (!panel) return;
    const isOpen = panel.style.display !== 'none' && panel.dataset.open === '1';
    if (!isOpen) {
        panel.style.display = 'block';
        panel.dataset.open = '1';
        const uploadTargetEl = document.getElementById('upload-target-path');
        if (uploadTargetEl) {
            const p = window.currentPath ? window.currentPath.replace(/^\/+|\/+$/g, '') : '';
            uploadTargetEl.innerText = p ? `/home/container/${p}/` : '/home/container/';
        }
    } else {
        triggerMultiFilePicker();
    }
}

function closeUploadDropzone() {
    const panel = document.getElementById('upload-dropzone-panel');
    if (!panel) return;
    panel.style.display = 'none';
    panel.dataset.open = '';
}

function triggerMultiFilePicker() {
    const fileInput = document.getElementById('file-upload');
    if (fileInput) fileInput.click();
}

function triggerFolderPicker() {
    const folderInput = document.getElementById('folder-upload');
    if (folderInput) folderInput.click();
}

function readAllDirectoryEntries(reader) {
    return new Promise((resolve, reject) => {
        const allEntries = [];
        function readBatch() {
            reader.readEntries(batch => {
                if (!batch || batch.length === 0) {
                    resolve(allEntries);
                } else {
                    allEntries.push(...batch);
                    readBatch();
                }
            }, reject);
        }
        readBatch();
    });
}

async function traverseDropEntry(entry, filesOut, emptyDirsOut) {
    if (entry.isFile) {
        const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
        const relPath = (entry.fullPath || file.name).replace(/^\/+/, '') || file.name;
        filesOut.push({ file, relativePath: relPath });
    } else if (entry.isDirectory) {
        const dirPath = (entry.fullPath || entry.name).replace(/^\/+/, '');
        const children = await readAllDirectoryEntries(entry.createReader());
        if (!children.length && dirPath) {
            emptyDirsOut.push(dirPath);
        } else {
            for (const child of children) {
                await traverseDropEntry(child, filesOut, emptyDirsOut);
            }
        }
    }
}

async function collectDroppedItems(dataTransfer) {
    const filesOut = [];
    const emptyDirsOut = [];
    const items = dataTransfer && dataTransfer.items ? Array.from(dataTransfer.items) : [];
    const syncEntries = [];
    const syncFallbackFiles = [];

    items.forEach(item => {
        if (item.kind !== 'file') return;
        if (typeof item.webkitGetAsEntry === 'function') {
            const entry = item.webkitGetAsEntry();
            if (entry) {
                syncEntries.push(entry);
                return;
            }
        }
        const f = item.getAsFile();
        if (f) syncFallbackFiles.push(f);
    });

    if (syncEntries.length > 0) {
        for (const entry of syncEntries) {
            await traverseDropEntry(entry, filesOut, emptyDirsOut);
        }
    }
    syncFallbackFiles.forEach(f => {
        filesOut.push({ file: f, relativePath: f.webkitRelativePath || f.name });
    });

    if (filesOut.length === 0 && emptyDirsOut.length === 0 && dataTransfer && dataTransfer.files && dataTransfer.files.length > 0) {
        Array.from(dataTransfer.files).forEach(f => {
            filesOut.push({ file: f, relativePath: f.webkitRelativePath || f.name });
        });
    }
    return { entries: filesOut, emptyDirs: emptyDirsOut };
}

function initUploadDropzone() {
    const dropzone = document.getElementById('upload-dropzone');
    if (!dropzone || dropzone.dataset.bound === '1') return;
    dropzone.dataset.bound = '1';

    const filesTab = document.getElementById('tab-files');
    if (filesTab && filesTab.dataset.dropGuard !== '1') {
        filesTab.dataset.dropGuard = '1';
        filesTab.addEventListener('dragover', (e) => e.preventDefault());
        filesTab.addEventListener('drop', (e) => e.preventDefault());
    }

    ['dragenter', 'dragover'].forEach(evtName => {
        dropzone.addEventListener(evtName, (e) => {
            e.preventDefault();
            e.stopPropagation();
            dropzone.classList.add('dragover');
        });
    });

    dropzone.addEventListener('dragleave', (e) => {
        e.preventDefault();
        e.stopPropagation();
        if (!dropzone.contains(e.relatedTarget)) {
            dropzone.classList.remove('dragover');
        }
    });

    dropzone.addEventListener('drop', async (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.remove('dragover');
        try {
            const path = window.currentPath || '';
            const { entries, emptyDirs } = await collectDroppedItems(e.dataTransfer);
            if (!entries.length && !emptyDirs.length) return;
            await uploadEntriesBatch(entries, emptyDirs, path);
        } catch (err) {
            console.error('Drop upload error:', err);
            alert('Upload failed: ' + (err.message || err));
        }
    });
}

function sendUploadFormBatch(formData, onProgress, url) {
    return new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.upload.onprogress = e => {
            if (e.lengthComputable) onProgress(e.loaded);
        };
        xhr.onload = () => {
            const data = xhr.response || {};
            if (xhr.status === 200 && data.success) return resolve(data);
            if (xhr.status === 409 && data.can_replace && !formData.has('overwrite')) {
                if (!confirm(data.message + '\nReplace the existing files?')) return resolve(null);
                formData.set('overwrite', '1');
                return resolve(sendUploadFormBatch(formData, onProgress, url));
            }
            const reason = xhr.status === 413 ? 'The upload exceeds the server size limit.'
                : data.message || data.error || 'Upload failed with status ' + xhr.status;
            reject(new Error(reason));
        };
        xhr.onerror = () => reject(new Error('Network error during upload.'));
        xhr.open('POST', url, true);
        xhr.responseType = 'json';
        xhr.send(formData);
    });
}

let uploading = false;
let hideProgressTimer;
async function uploadEntriesBatch(entries, emptyDirs = [], path = window.currentPath || '') {
    if (!entries.length && !emptyDirs.length) return;
    if (uploading) {
        fileNotice('An upload is already running. Wait for it to finish and select your files again.', true);
        return;
    }
    const url = window.withServerId('/api/upload?path=' + encodeURIComponent(path));

    const container = document.getElementById('upload-progress-container');
    const bar = document.getElementById('upload-progress-bar');
    const percentText = document.getElementById('upload-percentage');
    const sizeText = document.getElementById('upload-size');
    const nameText = document.getElementById('upload-filename-text');
    const speedText = document.getElementById('upload-speed');

    if (!container) return;

    const totalFiles = entries.length;
    const totalBytes = entries.reduce((sum, item) => sum + (item.file ? item.file.size : 0), 0);
    const labelText = totalFiles === 1
        ? (entries[0].relativePath || entries[0].file.name)
        : `${totalFiles} file(s)${emptyDirs.length ? ` + ${emptyDirs.length} folder(s)` : ''}`;

    nameText.innerText = labelText;
    container.style.setProperty('display', 'block', 'important');
    bar.style.width = '0%';
    percentText.innerText = '0%';
    sizeText.innerText = `0.00 MB / ${(totalBytes / (1024 * 1024)).toFixed(2)} MB`;
    speedText.innerText = '0 KB/s';

    const MAX_FILES_PER_BATCH = 40;
    const MAX_BYTES_PER_BATCH = 20 * 1024 * 1024;
    const batches = [];
    let currentBatch = [];
    let currentBatchBytes = 0;

    entries.forEach(item => {
        const fsize = item.file ? item.file.size : 0;
        if (currentBatch.length > 0 && (currentBatch.length >= MAX_FILES_PER_BATCH || currentBatchBytes + fsize > MAX_BYTES_PER_BATCH)) {
            batches.push(currentBatch);
            currentBatch = [];
            currentBatchBytes = 0;
        }
        currentBatch.push(item);
        currentBatchBytes += fsize;
    });
    if (currentBatch.length > 0 || (batches.length === 0 && emptyDirs.length > 0)) {
        batches.push(currentBatch);
    }

    const startTime = Date.now();
    let uploadedBaseBytes = 0;
    let saved = 0;
    uploading = true;
    clearTimeout(hideProgressTimer);
    fileNotice('');

    try {
        for (let i = 0; i < batches.length; i++) {
            const batch = batches[i];
            const formData = new FormData();
            if (i === 0 && emptyDirs.length > 0) {
                emptyDirs.forEach(d => formData.append('empty_dirs', d));
            }
            const batchBytes = batch.reduce((s, item) => s + (item.file ? item.file.size : 0), 0);
            batch.forEach(item => {
                formData.append('files', item.file, item.file.name);
                formData.append('relative_paths', item.relativePath || item.file.name);
            });

            const result = await sendUploadFormBatch(formData, (batchLoaded) => {
                const effectiveLoaded = Math.min(totalBytes, uploadedBaseBytes + Math.min(batchBytes, batchLoaded));
                const percent = totalBytes > 0 ? Math.round((effectiveLoaded / totalBytes) * 100) : 100;
                bar.style.width = percent + '%';
                percentText.innerText = percent + '%';
                const loadedMB = (effectiveLoaded / (1024 * 1024)).toFixed(2);
                const totalMB = (totalBytes / (1024 * 1024)).toFixed(2);
                sizeText.innerText = `${loadedMB} MB / ${totalMB} MB`;

                const duration = (Date.now() - startTime) / 1000;
                if (duration > 0) {
                    const speed = effectiveLoaded / duration;
                    speedText.innerText = speed > 1024 * 1024
                        ? (speed / (1024 * 1024)).toFixed(2) + ' MB/s'
                        : (speed / 1024).toFixed(2) + ' KB/s';
                }
            }, url);
            if (!result) {
                fileNotice('Upload cancelled. ' + saved + ' file(s) already saved to /home/container/' + path);
                return;
            }
            saved += result.uploaded_count;
            uploadedBaseBytes += batchBytes;
        }

        bar.style.width = '100%';
        percentText.innerText = `Complete! (${totalFiles} file${totalFiles === 1 ? '' : 's'})`;
        fileNotice('Upload complete. Saved to /home/container/' + path);
    } catch (err) {
        fileNotice('Upload failed. ' + err.message + (saved ? ' ' + saved + ' file(s) already saved.' : ''), true);
    } finally {
        uploading = false;
        hideProgressTimer = setTimeout(() => { container.style.display = 'none'; }, 800);
        if (path === window.currentPath) await loadFiles();
    }
}

window.uploadSelectedFiles = function (inputEl) {
    const el = inputEl || document.getElementById('file-upload');
    if (!el || !el.files || !el.files.length) return;
    const entries = Array.from(el.files).map(file => ({
        file,
        relativePath: file.webkitRelativePath || file.name
    }));
    el.value = '';
    uploadEntriesBatch(entries, []);
};

window.uploadFile = window.uploadSelectedFiles;

function deleteFile(filename) {
    if (!confirm(`Delete ${filename}?`)) return;
    fetch(window.withServerId('/api/delete'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ server_id: window.activeServerId || null, filename, path: window.currentPath || '' })
    }).then(() => loadFiles());
}

function deleteSelectedFiles() {
    const selected = selectedNames();
    if (selected.length === 0) {
        alert('Select files to delete');
        return;
    }

    if (!confirm(`Delete ${selected.length} selected items?`)) return;

    fetch(window.withServerId('/api/delete'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ server_id: window.activeServerId || null, filenames: selected, path: window.currentPath || '' })
    }).then(() => {
        document.getElementById('select-all').checked = false;
        loadFiles();
    });
}

function renameFile(oldName) {
    const newName = prompt(`Rename ${oldName} to:`, oldName);
    if (!newName || newName === oldName) return;

    fetch(window.withServerId('/api/rename'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            server_id: window.activeServerId || null,
            old_name: oldName,
            new_name: newName,
            path: window.currentPath || ''
        })
    }).then(res => res.json()).then(data => {
        if (data.success) {
            loadFiles();
        } else {
            alert('Rename failed: ' + data.message);
        }
    });
}

async function unzipFile(filename) {
    const path = window.currentPath || '';
    fileNotice('Extracting ' + filename + '…');
    try {
        const data = await fileAction('/api/unzip', { path, filename });
        if (!data) return fileNotice('Extraction cancelled.');
        if (path === window.currentPath) await loadFiles();
        fileNotice('Extracted ' + data.extracted_count + ' file(s) to /home/container/' + path);
    } catch (err) {
        fileNotice('Unzip failed. ' + err.message, true);
    }
}

async function zipSelectedFiles() {
    const selected = selectedNames();
    if (selected.length === 0) {
        alert('Select files to zip');
        return;
    }

    let zipName = prompt('Enter zip archive name:', 'archive.zip');
    if (!zipName) return;
    if (!/\.zip$/i.test(zipName)) zipName += '.zip';
    const path = window.currentPath || '';
    fileNotice('Creating ' + zipName + '…');
    try {
        await fileAction('/api/zip', { files: selected, zip_name: zipName, path });
        if (path === window.currentPath) await loadFiles();
        fileNotice('Created ' + zipName + ' in /home/container/' + path);
    } catch (err) {
        fileNotice('Zip failed. ' + err.message, true);
    }
}

function toggleSidebar() {
    const sidebar = document.querySelector('.sidebar');
    const overlay = document.getElementById('mobile-overlay');
    sidebar.classList.toggle('active');
    if (overlay) overlay.style.display = sidebar.classList.contains('active') ? 'block' : 'none';
}
