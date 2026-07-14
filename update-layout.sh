#!/bin/bash

echo "=================================================="
echo "🔄 MEMPERBARUI BACKEND & LAYOUT TABS WHATSAPP 3003"
echo "=================================================="

cd hs-super-app

# 1. Update server.js untuk mendukung API hapus sesi / logout paksa
cat << 'EON' > server.js
const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = 3003;

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'history.json');
const ACCOUNTS_FILE = path.join(DATA_DIR, 'accounts.json');

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR);
let db = { devices: {} };
let accounts = { adminIPs: [], customers: {} };

if (fs.existsSync(DB_FILE)) { try { db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch (e) {} }
if (fs.existsSync(ACCOUNTS_FILE)) { try { accounts = JSON.parse(fs.readFileSync(ACCOUNTS_FILE, 'utf8')); } catch (e) {} }

const saveDb = () => fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
const saveAccounts = () => fs.writeFileSync(ACCOUNTS_FILE, JSON.stringify(accounts, null, 2));

app.post('/api/mikrotik/login', (req, res) => {
    const { username, ip, mac, device, comment, uptime, used, sisa } = req.body;
    if (!mac || !username) return res.status(400).send('MAC and Username required');

    const key = `${username}_${mac.replace(/:/g, '')}`;
    const sekarang = new Date().toISOString();

    if (!db.devices[key]) {
        db.devices[key] = {
            key, mac, username, ip: ip || '-',
            device_name: device || 'Unknown Device',
            identity: comment || 'No Identity',
            uptime_mikrotik: uptime || '0m',
            used: used || '0 MB', sisa_kuota: sisa || 'Unlimited',
            status: 'online', last_activity: sekarang, expired_date: null, history: []
        };
    } else {
        db.devices[key].status = 'online';
        db.devices[key].ip = ip || db.devices[key].ip;
        db.devices[key].device_name = device || db.devices[key].device_name;
        db.devices[key].identity = comment || db.devices[key].identity;
        db.devices[key].uptime_mikrotik = uptime || db.devices[key].uptime_mikrotik;
        db.devices[key].used = used || db.devices[key].used;
        db.devices[key].sisa_kuota = sisa || db.devices[key].sisa_kuota;
        db.devices[key].last_activity = sekarang;
    }

    db.devices[key].history.push({ login_time: sekarang, logout_time: null, duration_system: null });
    saveDb();
    res.send('OK');
});

app.post('/api/mikrotik/logout', (req, res) => {
    const { username, mac } = req.body;
    if (!mac || !username) return res.status(400).send('MAC and Username required');

    const key = `${username}_${mac.replace(/:/g, '')}`;
    const sekarang = new Date();

    if (db.devices[key]) {
        db.devices[key].status = 'offline';
        db.devices[key].last_activity = sekarang.toISOString();

        const lastLogIdx = db.devices[key].history.length - 1;
        if (lastLogIdx >= 0 && !db.devices[key].history[lastLogIdx].logout_time) {
            const loginTime = new Date(db.devices[key].history[lastLogIdx].login_time);
            const diffMs = sekarang - loginTime;
            
            const secs = Math.floor(diffMs / 1000);
            const hrs = Math.floor(secs / 3600);
            const mins = Math.floor((secs % 3600) / 60);
            
            db.devices[key].history[lastLogIdx].logout_time = sekarang.toISOString();
            db.devices[key].history[lastLogIdx].duration_system = hrs > 0 ? `${hrs}j ${mins}m` : `${mins}m ${secs % 60}d`;
        }
        saveDb();
    }
    res.send('OK');
});

// API paksa logout dari dashboard website
app.post('/api/admin/force-logout', (req, res) => {
    const { key } = req.body;
    if (db.devices[key]) {
        db.devices[key].status = 'offline';
        const sekarang = new Date();
        const lastLogIdx = db.devices[key].history.length - 1;
        if (lastLogIdx >= 0 && !db.devices[key].history[lastLogIdx].logout_time) {
            db.devices[key].history[lastLogIdx].logout_time = sekarang.toISOString();
            db.devices[key].history[lastLogIdx].duration_system = "Forced Out";
        }
        saveDb();
        return res.json({ success: true });
    }
    res.status(404).json({ success: false });
});

app.get('/api/auth/status', (req, res) => {
    const clientIP = req.ip || req.headers['x-forwarded-for'] || req.socket.remoteAddress;
    if (accounts.adminIPs.includes(clientIP)) return res.json({ role: 'admin' });
    
    for (const user in accounts.customers) {
        if (accounts.customers[user].loggedIPs && accounts.customers[user].loggedIPs.includes(clientIP)) {
            return res.json({ role: 'customer', username: user, allowedUsers: accounts.customers[user].allowedUsers });
        }
    }
    res.json({ role: 'guest' });
});

app.post('/api/auth/login', (req, res) => {
    const { username, password } = req.body;
    const clientIP = req.ip || req.headers['x-forwarded-for'] || req.socket.remoteAddress;

    if (username === 'admin' && password === 'AdminRahasia123') {
        if (!accounts.adminIPs.includes(clientIP)) accounts.adminIPs.push(clientIP);
        saveAccounts();
        return res.json({ success: true, role: 'admin' });
    }

    if (accounts.customers[username] && accounts.customers[username].password === password) {
        if (!accounts.customers[username].loggedIPs) accounts.customers[username].loggedIPs = [];
        if (!accounts.customers[username].loggedIPs.includes(clientIP)) accounts.customers[username].loggedIPs.push(clientIP);
        saveAccounts();
        return res.json({ success: true, role: 'customer' });
    }
    res.status(401).json({ success: false, message: 'Kredensial salah' });
});

app.post('/api/admin/create-user', (req, res) => {
    const { username, password, allowedUsers } = req.body;
    if (!username || !password) return res.status(400).json({ success: false, message: 'Lengkapi data' });

    accounts.customers[username] = { password, allowedUsers: allowedUsers || [], loggedIPs: [] };
    saveAccounts();
    res.json({ success: true, message: 'User Pelanggan Berhasil Dibuat' });
});

app.get('/api/admin/get-users', (req, res) => {
    res.json(accounts.customers);
});

app.post('/api/admin/set-expired', (req, res) => {
    const { targetUsername, expiredDate } = req.body;
    let updated = false;

    for (const key in db.devices) {
        if (db.devices[key].username === targetUsername) {
            db.devices[key].expired_date = expiredDate;
            updated = true;
        }
    }
    if (updated) { saveDb(); return res.json({ success: true }); }
    res.status(404).json({ success: false, message: 'User tidak aktif' });
});

app.get('/api/data/monitor', (req, res) => {
    const clientIP = req.ip || req.headers['x-forwarded-for'] || req.socket.remoteAddress;
    let allowedUsers = null;
    let isCustomer = false;

    if (accounts.adminIPs.includes(clientIP)) {
        allowedUsers = null; 
    } else {
        for (const user in accounts.customers) {
            if (accounts.customers[user].loggedIPs && accounts.customers[user].loggedIPs.includes(clientIP)) {
                allowedUsers = accounts.customers[user].allowedUsers;
                isCustomer = true; break;
            }
        }
        if (!isCustomer) return res.status(403).json({ message: 'Akses ditolak' });
    }

    let devicesArr = Object.values(db.devices);
    if (allowedUsers) {
        devicesArr = devicesArr.filter(d => allowedUsers.includes(d.username));
    }

    devicesArr.sort((a, b) => {
        if (a.expired_date && !b.expired_date) return -1;
        if (!a.expired_date && b.expired_date) return 1;
        return new Date(b.last_activity) - new Date(a.last_activity);
    });

    const activeCount = devicesArr.filter(d => d.status === 'online').length;
    res.json({ activeCount, devices: devicesArr });
});

app.listen(PORT, '0.0.0.0', () => console.log(`Super Web Server aktif di port ${PORT}`));
EON

# 2. Update public/index.html dengan Desain WhatsApp Navigation Tabs Modern
cat << 'EON' > public/index.html
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SUPER WEB LIVE MONITORING</title>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <script src="https://cdn.tailwindcss.com"></script>
    <script src="https://code.jquery.com/jquery-3.6.4.min.js"></script>
    <style>
        body { font-family: 'Plus Jakarta Sans', sans-serif; background-color: #0b0f19; padding-bottom: 70px; }
        .active-tab { border-bottom: 3px solid #6366f1; color: #fff !important; }
    </style>
</head>
<body class="text-slate-100 min-h-screen">

    <div id="loginOverlay" class="fixed inset-0 bg-black/80 backdrop-blur-md flex items-center justify-center z-50 hidden">
        <div class="bg-slate-900 border border-slate-800 p-8 rounded-3xl shadow-2xl w-full max-w-sm">
            <div class="text-center mb-6">
                <div class="w-14 h-14 bg-indigo-500/10 text-indigo-400 rounded-2xl flex items-center justify-center text-2xl mx-auto mb-3 border border-indigo-500/20"><i class="fa-solid fa-lock"></i></div>
                <h2 class="text-xl font-extrabold text-white">Sign In Gateway</h2>
            </div>
            <div class="space-y-4">
                <input type="text" id="loginUser" placeholder="Username" class="w-full bg-slate-950 border border-slate-800 rounded-xl p-3 text-sm focus:border-indigo-500 outline-none">
                <input type="password" id="loginPass" placeholder="Password Access" class="w-full bg-slate-950 border border-slate-800 rounded-xl p-3 text-sm focus:border-indigo-500 outline-none">
                <button onclick="submitLogin()" class="w-full bg-indigo-600 hover:bg-indigo-500 font-bold p-3 rounded-xl text-sm transition shadow-lg active:scale-[0.98]">AUTHENTICATE</button>
            </div>
        </div>
    </div>

    <div class="container mx-auto p-4 sm:p-6 max-w-7xl">
        
        <header class="flex justify-between items-center border-b border-slate-900 pb-4 mb-4">
            <div>
                <h1 class="text-xl font-black text-white tracking-tight">Hesya Monitor Center</h1>
                <p id="roleLabel" class="text-[10px] text-yellow-400 font-bold tracking-widest uppercase">Verifying Session...</p>
            </div>
            <div class="bg-emerald-500/10 text-emerald-400 px-3 py-1.5 rounded-full border border-emerald-500/20 text-xs font-black">
                <span id="activeCounter">0</span> Perangkat Online
            </div>
        </header>

        <div class="flex border-b border-slate-800 text-slate-400 text-xs font-bold uppercase tracking-wider mb-6 bg-slate-900/40 rounded-t-xl sticky top-0 backdrop-blur z-40">
            <button onclick="switchTab('home')" id="tab-home" class="flex-1 py-3 text-center active-tab transition"><i class="fa-solid fa-house mr-1.5"></i>Home Monitor</button>
            <button onclick="switchTab('users')" id="tab-users" class="flex-1 py-3 text-center transition admin-only hidden"><i class="fa-solid fa-user-gear mr-1.5"></i>Manage Users</button>
            <button onclick="switchTab('database')" id="tab-database" class="flex-1 py-3 text-center transition"><i class="fa-solid fa-database mr-1.5"></i>Hotspot Db</button>
        </div>

        <div id="content-home" class="tab-content">
            <div id="cardsGrid" class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4"></div>
        </div>

        <div id="content-users" class="tab-content hidden">
            <div class="grid grid-cols-1 md:grid-cols-2 gap-6 mb-8">
                <div class="bg-slate-900/60 border border-slate-800 p-5 rounded-2xl">
                    <h3 class="text-xs font-bold text-indigo-400 mb-3 uppercase"><i class="fa-solid fa-plus mr-1.5"></i>Buat Akun Login Website Pelanggan</h3>
                    <div class="space-y-3">
                        <input type="text" id="newCustUser" placeholder="Username Login Pelanggan" class="w-full bg-slate-950 border border-slate-800 rounded-xl p-2.5 text-xs text-slate-200 outline-none">
                        <input type="password" id="newCustPass" placeholder="Password Login Pelanggan" class="w-full bg-slate-950 border border-slate-800 rounded-xl p-2.5 text-xs text-slate-200 outline-none">
                        <input type="text" id="allowedUsersList" placeholder="Hak Akses User Hotspot Mikrotik (Pisah koma)" class="w-full bg-slate-950 border border-slate-800 rounded-xl p-2.5 text-xs text-slate-200 outline-none">
                        <button onclick="createUser()" class="w-full bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-bold py-2.5 rounded-xl transition">SIMPAN USER BARU</button>
                    </div>
                </div>
                <div class="bg-slate-900/60 border border-slate-800 p-5 rounded-2xl flex flex-col justify-between">
                    <div>
                        <h3 class="text-xs font-bold text-emerald-400 mb-3 uppercase"><i class="fa-solid fa-calendar-days mr-1.5"></i>Kunci Masa Aktif Voucher Hotspot</h3>
                        <div class="space-y-3">
                            <input type="text" id="expTargetUser" placeholder="Nama User Hotspot Mikrotik" class="w-full bg-slate-950 border border-slate-800 rounded-xl p-2.5 text-xs text-slate-200 outline-none">
                            <input type="date" id="expDateValue" class="w-full bg-slate-950 border border-slate-800 rounded-xl p-2.5 text-xs text-indigo-400 outline-none font-bold">
                        </div>
                    </div>
                    <button onclick="setExpired()" class="w-full bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold py-2.5 rounded-xl transition mt-3">SET EXPIRED</button>
                </div>
            </div>
            
            <h3 class="text-xs font-bold uppercase tracking-widest text-slate-400 mb-3">Daftar Akun Pelanggan Website</h3>
            <div id="webUsersList" class="space-y-2"></div>
        </div>

        <div id="content-database" class="tab-content hidden">
            <div class="bg-slate-900/40 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
                <div class="p-4 bg-slate-900 border-b border-slate-800 flex justify-between items-center">
                    <span class="text-xs font-bold uppercase tracking-widest text-slate-300">Daftar Hotspot & Keterangan Note</span>
                    <span class="text-[10px] bg-slate-800 text-slate-400 px-2 py-0.5 rounded font-mono">Real-Time</span>
                </div>
                <div class="overflow-x-auto">
                    <table class="w-full text-left border-collapse text-xs">
                        <thead>
                            <tr class="bg-slate-950 border-b border-slate-800 text-slate-400 uppercase text-[10px] tracking-wider">
                                <th class="p-3">User Hotspot</th>
                                <th class="p-3">Nama Perangkat / MAC</th>
                                <th class="p-3">Keterangan / Note (Comment)</th>
                                <th class="p-3">Status</th>
                                <th class="p-3 text-center">Tindakan</th>
                            </tr>
                        </thead>
                        <tbody id="dbTableBody" class="divide-y divide-slate-800/60 font-mono"></tbody>
                    </table>
                </div>
            </div>
        </div>

    </div>

    <div id="logModal" class="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 hidden">
        <div class="bg-slate-900 w-full max-w-xl rounded-3xl border border-slate-800 flex flex-col max-h-[80vh]">
            <div class="p-5 border-b border-slate-800 flex justify-between items-center">
                <div><h3 class="font-extrabold text-white text-sm">Log Sesi Masuk Keluar</h3><p id="modalSub" class="text-[10px] text-slate-500 mt-0.5"></p></div>
                <button onclick="$('#logModal').addClass('hidden')" class="w-8 h-8 rounded-xl bg-slate-800 text-slate-400 flex items-center justify-center"><i class="fa-solid fa-xmark"></i></button>
            </div>
            <div id="logModalContent" class="p-5 overflow-y-auto space-y-3 flex-1 text-xs"></div>
        </div>
    </div>

    <script>
        const API_BASE = window.location.origin;
        let globalData = [];
        let userRole = 'guest';

        async function verifyIP() {
            const res = await fetch(`${API_BASE}/api/auth/status`);
            const auth = await res.json();
            userRole = auth.role;
            
            if (auth.role === 'guest') {
                $('#loginOverlay').removeClass('hidden');
            } else {
                $('#loginOverlay').addClass('hidden');
                $('#roleLabel').text("ACCOUNT ROLE: " + auth.role);
                if (auth.role === 'admin') {
                    $('.admin-only').removeClass('hidden');
                    loadWebUsers();
                }
                startPolling();
            }
        }

        function switchTab(tabId) {
            $('.tab-content').addClass('hidden');
            $(`button[id^="tab-"]`).removeClass('active-tab');
            
            $(`#content-${tabId}`).removeClass('hidden');
            $(`#tab-${tabId}`).addClass('active-tab');
        }

        async function submitLogin() {
            const username = $('#loginUser').val();
            const password = $('#loginPass').val();
            const res = await fetch(`${API_BASE}/api/auth/login`, {
                method: 'POST', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ username, password })
            });
            const data = await res.json();
            if (data.success) location.reload(); else alert(data.message);
        }

        async function createUser() {
            const username = $('#newCustUser').val();
            const password = $('#newCustPass').val();
            const allowedUsers = $('#allowedUsersList').val().split(',').map(u => u.trim());
            const res = await fetch(`${API_BASE}/api/admin/create-user`, {
                method: 'POST', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ username, password, allowedUsers })
            });
            const data = await res.json();
            alert(data.message); if (data.success) location.reload();
        }

        async function loadWebUsers() {
            const res = await fetch(`${API_BASE}/api/admin/get-users`);
            const users = await res.json();
            let html = "";
            for (const u in users) {
                html += `
                    <div class="bg-slate-950/80 border border-slate-800 p-3 rounded-xl flex justify-between items-center text-xs">
                        <div>
                            <span class="font-bold text-indigo-400"><i class="fa-solid fa-user-circle mr-1"></i> ${u}</span>
                            <span class="text-slate-500 mx-2">|</span>
                            <span class="text-slate-400">Monitoring: <b class="text-slate-200">${users[u].allowedUsers.join(', ')}</b></span>
                        </div>
                        <span class="text-[10px] bg-slate-800 text-slate-500 px-2 py-0.5 rounded font-mono">Password: ${users[u].password}</span>
                    </div>
                `;
            }
            $('#webUsersList').html(html || '<div class="text-slate-600 text-center py-2">Belum ada user dibuat.</div>');
        }

        async function setExpired() {
            const targetUsername = $('#expTargetUser').val();
            const expiredDate = $('#expDateValue').val();
            const res = await fetch(`${API_BASE}/api/admin/set-expired`, {
                method: 'POST', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ targetUsername, expiredDate })
            });
            const data = await res.json();
            if (data.success) { alert('Expired berhasil dikunci'); location.reload(); } else alert(data.message);
        }

        async function forceLogout(key) {
            if(!confirm("Paksa logout perangkat ini dari sistem monitor?")) return;
            const res = await fetch(`${API_BASE}/api/admin/force-logout`, {
                method: 'POST', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ key })
            });
            const data = await res.json();
            if(data.success) fetchMonitor();
        }

        function startPolling() {
            fetchMonitor();
            setInterval(fetchMonitor, 4000);
        }

        async function fetchMonitor() {
            try {
                const res = await fetch(`${API_BASE}/api/data/monitor`);
                const result = await res.json();
                $('#activeCounter').text(result.activeCount);
                globalData = result.devices;
                renderCards(result.devices);
                renderDatabaseTable(result.devices);
            } catch (e) {}
        }

        function renderCards(devices) {
            let html = "";
            devices.forEach((dev, index) => {
                const isOnline = dev.status === 'online';
                let expiredBadge = dev.expired_date ? `
                    <div class="bg-rose-500/10 border border-rose-500/20 px-2 py-1 rounded-lg mb-2 flex justify-between items-center text-[10px]">
                        <span class="text-rose-400 font-bold">Masa Aktif:</span>
                        <span class="text-white font-black bg-rose-600 px-1.5 rounded">${dev.expired_date}</span>
                    </div>
                ` : "";

                html += `
                    <div onclick="showLogs('${dev.key}')" class="bg-slate-900 border ${isOnline?'border-indigo-500/30 shadow-indigo-500/5':'border-slate-800'} rounded-2xl p-4 cursor-pointer hover:border-slate-700 transition flex flex-col justify-between">
                        <div>
                            ${expiredBadge}
                            <div class="flex justify-between items-center mb-2">
                                <span class="text-[10px] font-bold text-slate-500">DEV #${index+1}</span>
                                <span class="text-[9px] font-black px-1.5 py-0.5 rounded ${isOnline?'bg-emerald-500/10 text-emerald-400':'bg-slate-800 text-slate-500'}">${dev.status.toUpperCase()}</span>
                            </div>
                            <div class="mb-2">
                                <div class="text-xs font-bold text-indigo-400 truncate">${dev.identity}</div>
                                <div class="text-base font-black text-white truncate"><i class="fa-solid fa-user text-xs text-slate-500 mr-1"></i>${dev.username}</div>
                            </div>
                            <div class="bg-slate-950/80 rounded-xl p-2.5 text-[11px] font-mono text-slate-400 space-y-0.5">
                                <div class="text-slate-300 font-sans font-bold truncate mb-1"><i class="fa-solid fa-laptop text-cyan-400 mr-1"></i> ${dev.device_name}</div>
                                <div>IP: ${dev.ip}</div>
                            </div>
                        </div>
                        <div class="mt-3 grid grid-cols-2 gap-1 text-[9px]">
                            <div class="bg-slate-950 p-1.5 rounded-lg border border-slate-800 truncate"><span class="text-slate-500 block">Kuota:</span><span class="text-slate-200 font-bold">${dev.used}</span></div>
                            <div class="bg-slate-950 p-1.5 rounded-lg border border-slate-800 truncate"><span class="text-slate-500 block">Sisa:</span><span class="text-cyan-400 font-bold">${dev.sisa_kuota}</span></div>
                        </div>
                    </div>
                `;
            });
            $('#cardsGrid').html(html || '<div class="col-span-full text-center py-12 text-slate-600">Tidak ada perangkat aktif.</div>');
        }

        function renderDatabaseTable(devices) {
            let html = "";
            devices.forEach(dev => {
                const isOnline = dev.status === 'online';
                html += `
                    <tr class="hover:bg-slate-900/60 transition">
                        <td class="p-3 text-white font-bold"><i class="fa-solid fa-user text-slate-600 mr-1.5"></i>${dev.username}</td>
                        <td class="p-3 text-slate-400 font-sans"><div class="font-bold text-slate-200">${dev.device_name}</div><div class="text-[10px] text-slate-500">${dev.mac}</div></td>
                        <td class="p-3 text-cyan-400 font-sans font-medium">${dev.identity}</td>
                        <td class="p-3"><span class="px-2 py-0.5 rounded text-[10px] ${isOnline?'bg-emerald-500/10 text-emerald-400':'bg-slate-800 text-slate-500'}">${dev.status.toUpperCase()}</span></td>
                        <td class="p-3 text-center">
                            <button onclick="event.stopPropagation(); forceLogout('${dev.key}')" class="bg-rose-600/20 text-rose-400 border border-rose-500/20 hover:bg-rose-600 hover:text-white px-2 py-1 rounded transition text-[10px] font-sans font-bold">
                                <i class="fa-solid fa-power-off mr-1"></i> LOGOUT
                            </button>
                        </td>
                    </tr>
                `;
            });
            $('#dbTableBody').html(html || '<tr><td colspan="5" class="text-center p-6 text-slate-600">Kosong</td></tr>');
        }

        function showLogs(key) {
            const dev = globalData.find(d => d.key === key);
            if (!dev) return;
            $('#modalSub').text(`USER: ${dev.username} | MAC: ${dev.mac}`);
            let html = "";
            if (dev.history && dev.history.length > 0) {
                dev.history.slice().reverse().forEach((log, index) => {
                    html += `
                        <div class="bg-slate-950 p-3 rounded-xl border border-slate-800 space-y-0.5 font-mono">
                            <div class="text-slate-500 font-bold text-[10px]">SESI #${dev.history.length - index}</div>
                            <div class="text-emerald-400">LOGIN : ${log.login_time}</div>
                            <div class="text-rose-400">LOGOUT: ${log.logout_time || 'ONLINE'}</div>
                            <div class="text-indigo-400 font-bold pt-1 border-t border-slate-900 mt-1">DURASI SYSTEM: ${log.duration_system || 'Counting...'}</div>
                        </div>
                    `;
                });
            } else { html = `<div class="text-center text-slate-600 py-2">No Logs</div>`; }
            $('#logModalContent').html(html);
            $('#logModal').removeClass('hidden');
        }

        $(document).ready(verifyIP);
    </script>
</body>
</html>
EON

# 3. Build & Restart Container dengan Konfigurasi Baru
sudo docker compose down
sudo docker compose build --no-cache
sudo docker compose up -d

echo "=================================================="
echo "🎯 RE-LAYOUT TABS BERHASIL DIAPLIKASIKAN!"
echo "👉 Akses portal Anda di http://129.14.12.12:3003"
echo "=================================================="
