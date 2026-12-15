const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
if (!globalThis.crypto && crypto.webcrypto) {
    globalThis.crypto = crypto.webcrypto;
}
const os = require('os');
const http = require('http');
const https = require('https');
const net = require('net');
const tls = require('tls');
const { execFile, spawn } = require('child_process');
const { WebSocketServer } = require('ws');
const {
    generateRegistrationOptions,
    verifyRegistrationResponse,
    generateAuthenticationOptions,
    verifyAuthenticationResponse
} = require('@simplewebauthn/server');

const app = express();
const PORT = process.env.PORT || 3000;
const LARAVEL_API_BASE = process.env.LARAVEL_API_BASE || "http://172.17.0.1:8000/api"; 
const EXTERNAL_API_KEY = process.env.EXTERNAL_API_KEY || "HesyaSecretAPIKey2026_MajuBersama"; 

app.use(cors({
    origin: '*',
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json({ limit: '100mb' }));
app.use(express.urlencoded({ extended: true, limit: '100mb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/vendor/xterm', express.static(path.join(__dirname, 'node_modules/@xterm')));

const DATA_DIR = path.join(__dirname, 'data');
const BACKUP_DIR = path.join(DATA_DIR, '.backups');
const DB_FILE = path.join(DATA_DIR, 'history.json');
const ACCOUNTS_FILE = path.join(DATA_DIR, 'accounts.json');
const PERMISSIONS_FILE = path.join(DATA_DIR, 'permissions.json');
const PENDING_FILE = path.join(DATA_DIR, 'pending_vouchers.json'); 
const PAYMENTS_FILE = path.join(DATA_DIR, 'payments.json');
const MAC_HISTORY_FILE = path.join(DATA_DIR, 'mac_history.json'); 
const SYSTEM_LOG_FILE = path.join(DATA_DIR, 'api_debug.log');
const SSH_PROFILES_FILE = path.join(DATA_DIR, 'ssh_profiles.json');
const PASSKEYS_FILE = path.join(DATA_DIR, 'passkeys.json');
const MIKROTIK_CONFIG_FILE = path.join(DATA_DIR, 'mikrotik_config.json');
const NEXTDNS_CONFIG_FILE = path.join(DATA_DIR, 'nextdns_config.json');
const PARENTAL_FILE = path.join(DATA_DIR, 'nextdns_parental.json');

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(BACKUP_DIR)) fs.mkdirSync(BACKUP_DIR, { recursive: true });

let db = { devices: {} };
let accounts = { tokens: {}, adminAuth: { username: "admin", password: "AdminRahasia123" }, customers: {} };
let permissions = []; 
let pendingVouchers = []; 
let payments = [];
let macHistory = {};
let sshProfiles = [];
let passkeys = [];
let mikrotikConfig = {
    enabled: false,
    mode: 'api',
    host: '',
    port: 8728,
    username: '',
    password: '',
    wanInterface: 'ether1',
    swapRxTx: true,
    rejectUnauthorized: false
};
let nextdnsConfig = {
    enabled: false,
    apiKey: '',
    profileId: '',
    profileName: '',
    customerApiKey: ''
};
let executionQueue = [];

const writeBackupFileSync = (filePath, dataObj) => {
    try {
        const backupPath = path.join(BACKUP_DIR, path.basename(filePath));
        fs.writeFileSync(backupPath, JSON.stringify(dataObj, null, 2));
    } catch (e) {}
};

const loadJSONFileSync = (filePath, defaultStructure) => {
    const backupPath = path.join(BACKUP_DIR, path.basename(filePath));
    let primary = null;
    let backup = null;
    if (fs.existsSync(filePath)) {
        try { primary = JSON.parse(fs.readFileSync(filePath, 'utf8')); } catch (e) { primary = null; }
    }
    if (fs.existsSync(backupPath)) {
        try { backup = JSON.parse(fs.readFileSync(backupPath, 'utf8')); } catch (e) { backup = null; }
    }
    if (primary !== null) return primary;
    if (backup !== null) {
        try { fs.writeFileSync(filePath, JSON.stringify(backup, null, 2)); } catch (e) {}
        return backup;
    }
    return defaultStructure;
};

db = loadJSONFileSync(DB_FILE, { devices: {} });
accounts = loadJSONFileSync(ACCOUNTS_FILE, { tokens: {}, adminAuth: { username: "admin", password: "AdminRahasia123" }, customers: {} });
permissions = loadJSONFileSync(PERMISSIONS_FILE, []);
pendingVouchers = loadJSONFileSync(PENDING_FILE, []);
payments = loadJSONFileSync(PAYMENTS_FILE, []);
macHistory = loadJSONFileSync(MAC_HISTORY_FILE, {});
sshProfiles = loadJSONFileSync(SSH_PROFILES_FILE, null);
if (!Array.isArray(sshProfiles)) {
    sshProfiles = [
        {
            id: 'default-superadmin',
            label: 'Akses Cepat Utama',
            username: 'Superadmin',
            host: '129.14.12.1',
            port: 22
        }
    ];
    try {
        fs.writeFileSync(SSH_PROFILES_FILE, JSON.stringify(sshProfiles, null, 2));
        writeBackupFileSync(SSH_PROFILES_FILE, sshProfiles);
    } catch (e) {}
}
const saveSshProfiles = () => {
    fs.writeFileSync(SSH_PROFILES_FILE, JSON.stringify(sshProfiles, null, 2));
    writeBackupFileSync(SSH_PROFILES_FILE, sshProfiles);
};
passkeys = loadJSONFileSync(PASSKEYS_FILE, []);
if (!Array.isArray(passkeys)) passkeys = [];
const savePasskeys = () => {
    fs.writeFileSync(PASSKEYS_FILE, JSON.stringify(passkeys, null, 2));
    writeBackupFileSync(PASSKEYS_FILE, passkeys);
};
const loadedMktkCfg = loadJSONFileSync(MIKROTIK_CONFIG_FILE, null);
if (loadedMktkCfg && typeof loadedMktkCfg === 'object') {
    mikrotikConfig = {
        ...mikrotikConfig,
        ...loadedMktkCfg,
        port: parseInt(loadedMktkCfg.port, 10) || 8728,
        swapRxTx: loadedMktkCfg.swapRxTx === undefined ? true : Boolean(loadedMktkCfg.swapRxTx)
    };
}
const saveMikrotikConfig = () => {
    fs.writeFileSync(MIKROTIK_CONFIG_FILE, JSON.stringify(mikrotikConfig, null, 2));
    writeBackupFileSync(MIKROTIK_CONFIG_FILE, mikrotikConfig);
};
const loadedNextdnsCfg = loadJSONFileSync(NEXTDNS_CONFIG_FILE, null);
if (loadedNextdnsCfg && typeof loadedNextdnsCfg === 'object') {
    nextdnsConfig = {
        ...nextdnsConfig,
        ...loadedNextdnsCfg
    };
}
const saveNextdnsConfig = () => {
    fs.writeFileSync(NEXTDNS_CONFIG_FILE, JSON.stringify(nextdnsConfig, null, 2));
    writeBackupFileSync(NEXTDNS_CONFIG_FILE, nextdnsConfig);
};
if (!nextdnsConfig.customerApiKey || String(nextdnsConfig.customerApiKey).trim().length < 16) {
    nextdnsConfig.customerApiKey = 'hs_ndns_' + crypto.randomBytes(16).toString('hex');
    try { saveNextdnsConfig(); } catch (e) {}
}

const DEFAULT_PARENTAL_APPS = [
    {
        id: 'whatsapp',
        name: 'WhatsApp',
        category: 'Sosial & Chat',
        nativeServiceId: 'whatsapp',
        domains: [
            'whatsapp.com',
            'whatsapp.net',
            'wa.me',
            'whatsapp.biz',
            'whatsappbrand.com',
            'g.whatsapp.net',
            'web.whatsapp.com',
            'media.fna.whatsapp.net'
        ]
    },
    {
        id: 'tiktok',
        name: 'TikTok',
        category: 'Video & Hiburan',
        nativeServiceId: 'tiktok',
        domains: [
            'tiktok.com',
            'tiktokv.com',
            'tiktokcdn.com',
            'tiktokcdn-us.com',
            'ttwstatic.com',
            'byteoversea.com',
            'ibytedtos.com',
            'musical.ly',
            'snssdk.com',
            'vt.tiktok.com',
            'vm.tiktok.com'
        ]
    },
    {
        id: 'instagram',
        name: 'Instagram',
        category: 'Sosial Media',
        nativeServiceId: 'instagram',
        domains: [
            'instagram.com',
            'cdninstagram.com',
            'ig.me',
            'igcdn.com',
            'i.instagram.com',
            'graph.instagram.com',
            'scontent.cdninstagram.com'
        ]
    },
    {
        id: 'youtube',
        name: 'YouTube',
        category: 'Video & Hiburan',
        nativeServiceId: 'youtube',
        domains: [
            'youtube.com',
            'youtu.be',
            'googlevideo.com',
            'ytimg.com',
            'yt3.ggpht.com',
            'youtubei.googleapis.com',
            'youtube-nocookie.com',
            'm.youtube.com',
            'studio.youtube.com',
            'music.youtube.com'
        ]
    },
    {
        id: 'shopee',
        name: 'Shopee',
        category: 'E-Commerce',
        nativeServiceId: '',
        domains: [
            'shopee.co.id',
            'shopee.com',
            'shopeemobile.com',
            'susercontent.com',
            'shopee.io',
            'cf.shopee.co.id',
            'mall.shopee.co.id'
        ]
    },
    {
        id: 'blu_bca',
        name: 'blu BCA',
        category: 'Perbankan Digital',
        nativeServiceId: '',
        domains: [
            'blubybcadigital.id',
            'bcadigital.co.id',
            'api.bcadigital.co.id',
            'myblu.bcadigital.co.id',
            'cdn.blubybcadigital.id'
        ]
    },
    {
        id: 'bca_mobile',
        name: 'BCA mobile',
        category: 'Perbankan',
        nativeServiceId: '',
        domains: [
            'bca.co.id',
            'klikbca.com',
            'm.klikbca.com',
            'ibank.klikbca.com',
            'mobile.bca.co.id',
            'bcamobile.bca.co.id',
            'api.bca.co.id'
        ]
    },
    {
        id: 'my_bca',
        name: 'myBCA',
        category: 'Perbankan',
        nativeServiceId: '',
        domains: [
            'mybca.bca.co.id',
            'bca.co.id',
            'webapi.mybca.bca.co.id',
            'auth.bca.co.id'
        ]
    },
    {
        id: 'livin_mandiri',
        name: "Livin' Mandiri",
        category: 'Perbankan',
        nativeServiceId: '',
        domains: [
            'bankmandiri.co.id',
            'livinbymandiri.id',
            'livin.bankmandiri.co.id',
            'api.bankmandiri.co.id',
            'bmri.co.id',
            'kopra.bankmandiri.co.id'
        ]
    },
    {
        id: 'seabank',
        name: 'SeaBank',
        category: 'Perbankan Digital',
        nativeServiceId: '',
        domains: [
            'seabank.co.id',
            'seabank.com',
            'api.seabank.co.id',
            'cdn.seabank.co.id',
            'banking.seabank.co.id',
            'seamoney.com'
        ]
    }
];

const STRICT_DOMAIN_REGEX = /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

let parentalConfig = {
    apps: [],
    profiles: {}
};

const saveParentalConfig = () => {
    fs.writeFileSync(PARENTAL_FILE, JSON.stringify(parentalConfig, null, 2));
    writeBackupFileSync(PARENTAL_FILE, parentalConfig);
};

(() => {
    const loadedParental = loadJSONFileSync(PARENTAL_FILE, null);
    let dirty = !fs.existsSync(PARENTAL_FILE);
    if (loadedParental && typeof loadedParental === 'object') {
        parentalConfig = {
            apps: Array.isArray(loadedParental.apps) ? loadedParental.apps : [],
            profiles: loadedParental.profiles && typeof loadedParental.profiles === 'object' ? loadedParental.profiles : {}
        };
    } else {
        dirty = true;
    }
    const existingIds = new Set(parentalConfig.apps.map(a => a && a.id).filter(Boolean));
    for (const defApp of DEFAULT_PARENTAL_APPS) {
        if (!existingIds.has(defApp.id)) {
            parentalConfig.apps.push({
                id: defApp.id,
                name: defApp.name,
                category: defApp.category,
                nativeServiceId: defApp.nativeServiceId,
                domains: [...defApp.domains]
            });
            dirty = true;
        }
    }
    if (dirty) {
        try { saveParentalConfig(); } catch (e) {}
    }
})();

// Auto-recover accounts from local server backup if accounts.json was reset to trial-only during git pull / LFS pointer
try {
    const backupAccountsPath = path.join(BACKUP_DIR, path.basename(ACCOUNTS_FILE));
    const currentCustomerKeys = Object.keys((accounts && accounts.customers) || {});
    const isTrialOnly = currentCustomerKeys.length === 0 || (currentCustomerKeys.length === 1 && currentCustomerKeys[0] === 'trial');
    if (isTrialOnly && fs.existsSync(backupAccountsPath)) {
        const backupAccounts = JSON.parse(fs.readFileSync(backupAccountsPath, 'utf8'));
        const backupKeys = Object.keys((backupAccounts && backupAccounts.customers) || {});
        if (backupKeys.length > 1 || (backupKeys.length === 1 && backupKeys[0] !== 'trial')) {
            accounts = backupAccounts;
            fs.writeFileSync(ACCOUNTS_FILE, JSON.stringify(accounts, null, 2));
            console.log(`[BACKUP-RESTORE] Memulihkan ${backupKeys.length} akun pelanggan dari data/.backups/accounts.json`);
        }
    }
} catch (e) {}

if (!accounts.adminAuth) {
    accounts.adminAuth = { username: "admin", password: "AdminRahasia123" };
}

// Inisialisasi akun customer 'trial' bawaan jika belum ada
if (!accounts.customers) accounts.customers = {};
if (!accounts.customers["trial"]) {
    accounts.customers["trial"] = {
        password: "12",
        email: "trial@admin.local",
        allowedUsers: ["TrialUser"],
        expiredDate: "Unlimited",
        allowedProfiles: ["Limited"],
        maxUserLimit: 3,
        hargaPerBulan: 0,
        waktuTungguNilai: "60",
        waktuTungguSatuan: "menit"
    };
    fs.writeFileSync(ACCOUNTS_FILE, JSON.stringify(accounts, null, 2));
}

// Refresh backups on boot if primary data is richer than empty/trial-only
if (Object.keys(accounts.customers).length > 1 || !fs.existsSync(path.join(BACKUP_DIR, 'accounts.json'))) {
    writeBackupFileSync(ACCOUNTS_FILE, accounts);
}
if (Array.isArray(permissions) && permissions.length > 0) writeBackupFileSync(PERMISSIONS_FILE, permissions);
if (Array.isArray(payments) && payments.length > 0) writeBackupFileSync(PAYMENTS_FILE, payments);
if (db && db.devices && Object.keys(db.devices).length > 0) writeBackupFileSync(DB_FILE, db);
if (macHistory && Object.keys(macHistory).length > 0) writeBackupFileSync(MAC_HISTORY_FILE, macHistory);

const saveAccounts = () => { fs.writeFileSync(ACCOUNTS_FILE, JSON.stringify(accounts, null, 2)); writeBackupFileSync(ACCOUNTS_FILE, accounts); };
const savePermissions = () => { fs.writeFileSync(PERMISSIONS_FILE, JSON.stringify(permissions, null, 2)); writeBackupFileSync(PERMISSIONS_FILE, permissions); };
const savePendingVouchers = () => { fs.writeFileSync(PENDING_FILE, JSON.stringify(pendingVouchers, null, 2)); writeBackupFileSync(PENDING_FILE, pendingVouchers); };
const savePayments = () => { fs.writeFileSync(PAYMENTS_FILE, JSON.stringify(payments, null, 2)); writeBackupFileSync(PAYMENTS_FILE, payments); };
const saveMacHistory = () => { fs.writeFileSync(MAC_HISTORY_FILE, JSON.stringify(macHistory, null, 2)); writeBackupFileSync(MAC_HISTORY_FILE, macHistory); };

let isWritingDb = false;
const queueSaveDb = () => {
    if (isWritingDb) return;
    isWritingDb = true;
    setTimeout(() => {
        const jsonPayload = JSON.stringify(db, null, 2);
        fs.writeFile(DB_FILE, jsonPayload, 'utf8', () => {
            fs.writeFile(path.join(BACKUP_DIR, path.basename(DB_FILE)), jsonPayload, 'utf8', () => {
                isWritingDb = false;
            });
        });
    }, 100);
};

function dapatkanWaktuWIB() {
    return new Date();
}

function parseExpiredDate(val) {
    if (!val || val === "Unlimited") return null;
    const str = String(val).trim();
    if (!str) return null;
    const hasTz = /([Zz]|[+-]\d{2}:?\d{2})$/.test(str);
    const parsed = new Date(hasTz ? str : `${str}+07:00`);
    return isNaN(parsed.getTime()) ? null : parsed;
}

function writeSystemLog(category, actionType, detailObjectOrMessage) {
    const waktuWIB = new Date().toLocaleString('id-ID', { timeZone: 'Asia/Jakarta' });
    let detailText = typeof detailObjectOrMessage === 'object' ? JSON.stringify(detailObjectOrMessage, null, 2) : detailObjectOrMessage;
    const formatLog = `[${waktuWIB} WIB] [${category.toUpperCase()}] [${actionType}]\nPAYLOAD DATA:\n${detailText}\n-------------------------------------------\n`;
    
    try { fs.appendFileSync(SYSTEM_LOG_FILE, formatLog, 'utf8'); } catch(e){}

    if (process.env.LOG_BOT_URL) {
        fetch(`${process.env.LOG_BOT_URL}/api/log/trigger`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                category: category,
                actionType: actionType,
                detail: detailObjectOrMessage
            }),
            signal: AbortSignal.timeout(2000)
        }).catch(err => {});
    }
}

function parseTrafficStringToBytes(textVolume) {
    if (!textVolume || typeof textVolume !== 'string') return 0;
    const numVal = parseFloat(textVolume); if (isNaN(numVal)) return 0;
    const up = textVolume.toUpperCase();
    if (up.includes('EB')) return numVal * Math.pow(1024, 6);
    if (up.includes('PB')) return numVal * Math.pow(1024, 5);
    if (up.includes('TB')) return numVal * Math.pow(1024, 4);
    if (up.includes('GB')) return numVal * Math.pow(1024, 3);
    if (up.includes('MB')) return numVal * Math.pow(1024, 2);
    if (up.includes('KB')) return numVal * 1024;
    return numVal;
}

function formatTrafficBytes(totalBytes) {
    const bytes = Number(totalBytes) || 0;
    if (bytes <= 0) return '0 MB';
    const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB'];
    const idx = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
    if (idx < 2) return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
    return (bytes / Math.pow(1024, idx)).toFixed(2) + ' ' + units[idx];
}

function parseSpeedToBps(rawSpeed) {
    if (rawSpeed === undefined || rawSpeed === null || rawSpeed === '') return 0;
    if (typeof rawSpeed === 'number' && !isNaN(rawSpeed)) return Math.max(0, rawSpeed);
    const str = String(rawSpeed).trim().toUpperCase();
    const num = parseFloat(str);
    if (isNaN(num)) return 0;
    if (str.includes('GBPS') || str.includes('G')) return num * 1e9;
    if (str.includes('MBPS') || str.includes('M')) return num * 1e6;
    if (str.includes('KBPS') || str.includes('K')) return num * 1e3;
    return num;
}

function formatDurationReadable(totalMs) {
    if (!totalMs || totalMs <= 0 || isNaN(totalMs)) return "0 Mnt";
    const totalMenit = Math.floor(totalMs / 60000);
    const menit = totalMenit % 60;
    const totalJam = Math.floor(totalMenit / 60);
    const jam = totalJam % 24;
    const totalHari = Math.floor(totalJam / 24);
    const tahun = Math.floor(totalHari / 365);
    const sisaHariTahun = totalHari % 365;
    const bulan = Math.floor(sisaHariTahun / 30);
    const hari = sisaHariTahun % 30;

    const parts = [];
    if (tahun > 0) parts.push(`${tahun} Thn`);
    if (bulan > 0) parts.push(`${bulan} Bln`);
    if (hari > 0) parts.push(`${hari} Hr`);
    if (jam > 0) parts.push(`${jam} Jam`);
    if (menit > 0 || parts.length === 0) parts.push(`${menit} Mnt`);
    return parts.join(' ');
}

function hitungTotalUptime(history, status) {
    let totalMs = 0; const sekarang = dapatkanWaktuWIB();
    if (!history || !Array.isArray(history)) return "0 Mnt";
    history.forEach(session => {
        if (session.login_time && session.logout_time) totalMs += (new Date(session.logout_time) - new Date(session.login_time));
        else if (session.login_time && !session.logout_time && status === 'online') totalMs += (sekarang - new Date(session.login_time));
    });
    return formatDurationReadable(totalMs);
}

function cekApakahCustomerExpired(username) {
    const cust = accounts.customers[username];
    if (!cust || !cust.expiredDate || cust.expiredDate === "Unlimited") return false;
    const expDate = parseExpiredDate(cust.expiredDate);
    if (!expDate) return false;
    return Date.now() > expDate.getTime();
}

// ================= COORPORATE QUEUE WORKER ENGINE =================
let isProcessingQueue = false;
setInterval(async () => {
    if (executionQueue.length === 0 || isProcessingQueue) return;
    
    isProcessingQueue = true;
    const task = executionQueue.shift();
    
    if (task.action === 'kick' || task.action === 'kick_then_delete') {
        let laravelKickRes = "No Active Session";
        try {
            const resKick = await fetch(`${LARAVEL_API_BASE}/mikrotik/hotspot/kick-active`, { 
                method: 'POST', 
                headers: { 'Content-Type': 'application/json' }, 
                body: JSON.stringify({ username: task.name }),
                signal: AbortSignal.timeout(2500)
            });
            laravelKickRes = await resKick.text();
        } catch (e) { laravelKickRes = `Error: ${e.message}`; }

        for (let k in db.devices) {
            if (db.devices[k].username && db.devices[k].username.toLowerCase() === task.name.toLowerCase()) {
                db.devices[k].status = 'offline';
                const lastIdx = db.devices[k].history.length - 1;
                if (lastIdx >= 0 && !db.devices[k].history[lastIdx].logout_time) {
                    db.devices[k].history[lastIdx].logout_time = dapatkanWaktuWIB().toISOString();
                }
            }
        }
        queueSaveDb();

        writeSystemLog("QUEUE-WORKER", `EXECUTE-KICK-${task.reason || 'MANUAL'}`, { name: task.name, laravel_response: laravelKickRes });
        
        if (task.action === 'kick_then_delete') {
            executionQueue.unshift({ action: 'delete_only', name: task.name, reason: task.reason, owner: task.owner });
        }

    } else if (task.action === 'delete_only') {
        let laravelDeleteRes = "Not Executed";
        try {
            const resDel = await fetch(`${LARAVEL_API_BASE}/mikrotik/hotspot/delete-user`, { 
                method: 'POST', 
                headers: { 'Content-Type': 'application/json' }, 
                body: JSON.stringify({ username: task.name }),
                signal: AbortSignal.timeout(2500)
            });
            laravelDeleteRes = await resDel.text();
        } catch (e) { laravelDeleteRes = `Error: ${e.message}`; }
        writeSystemLog("QUEUE-WORKER", `STEP-2-DELETE-${task.reason || 'MANUAL'}`, { name: task.name, laravel_response: laravelDeleteRes });

    } else if (task.action === 'update') {
        let laravelUpdateRes = "Not Executed";
        try {
            const resUpdate = await fetch(`${LARAVEL_API_BASE}/mikrotik/hotspot/update-user`, { 
                method: 'POST', 
                headers: { 'Content-Type': 'application/json' }, 
                body: JSON.stringify({ old_username: task.oldName, name: task.name, password: task.password, profile: task.profile, comment: task.comment }),
                signal: AbortSignal.timeout(2500)
            });
            laravelUpdateRes = await resUpdate.text();
            writeSystemLog("QUEUE-WORKER", "EXECUTE-UPDATE-SUCCESS", { username: task.name, old_name: task.oldName, laravel_response: laravelUpdateRes });
        } catch (e) { writeSystemLog("QUEUE-WORKER", "EXECUTE-UPDATE-FAILED", { username: task.name, error: e.message }); }

    } else if (task.action === 'disable') {
        let laravelDisableRes = "Not Executed";
        try {
            const resDisable = await fetch(`${LARAVEL_API_BASE}/mikrotik/hotspot/disable-user`, { 
                method: 'POST', 
                headers: { 'Content-Type': 'application/json' }, 
                body: JSON.stringify({ username: task.name }),
                signal: AbortSignal.timeout(2500)
            });
            laravelDisableRes = await resDisable.text();
        } catch (e) { laravelDisableRes = `Error: ${e.message}`; }

        for (let k in db.devices) {
            if (db.devices[k].username && db.devices[k].username.toLowerCase() === task.name.toLowerCase()) {
                db.devices[k].status = 'offline';
                const lastIdx = db.devices[k].history.length - 1;
                if (lastIdx >= 0 && !db.devices[k].history[lastIdx].logout_time) {
                    db.devices[k].history[lastIdx].logout_time = dapatkanWaktuWIB().toISOString();
                }
            }
        }
        queueSaveDb();
        writeSystemLog("QUEUE-WORKER", `EXECUTE-DISABLE-${task.reason || 'MANUAL'}`, { name: task.name, laravel_response: laravelDisableRes });

    } else if (task.action === 'enable') {
        let laravelEnableRes = "Not Executed";
        try {
            const resEnable = await fetch(`${LARAVEL_API_BASE}/mikrotik/hotspot/enable-user`, { 
                method: 'POST', 
                headers: { 'Content-Type': 'application/json' }, 
                body: JSON.stringify({ username: task.name }),
                signal: AbortSignal.timeout(2500)
            });
            laravelEnableRes = await resEnable.text();
        } catch (e) { laravelEnableRes = `Error: ${e.message}`; }
        writeSystemLog("QUEUE-WORKER", "EXECUTE-ENABLE", { username: task.name, laravel_response: laravelEnableRes });

    } else if (task.action === 'insert') {
        try {
            const resAdd = await fetch(`${LARAVEL_API_BASE}/mikrotik/hotspot/add-user`, { 
                method: 'POST', 
                headers: { 'Content-Type': 'application/json' }, 
                body: JSON.stringify({ name: task.name, password: task.password, profile: task.profile, comment: task.comment }),
                signal: AbortSignal.timeout(2500)
            });
            const laravelAddRes = await resAdd.text();
            writeSystemLog("QUEUE-WORKER", "EXECUTE-INSERT-SUCCESS", { username: task.name, laravel_response: laravelAddRes });
        } catch (e) { writeSystemLog("QUEUE-WORKER", "EXECUTE-INSERT-FAILED", { username: task.name, error: e.message }); }
    }

    setTimeout(() => { isProcessingQueue = false; }, 1000);
}, 200);

// ================= ENDPOINT AUTOMATIC TRIAL (USERNAME ACAK & KOMENTAR SESUAI ADMIN) =================
app.post('/api/hotspot/trial-auto', async (req, res) => {
    const { mac } = req.body;
    const trialOwner = "trial";

    const ownerAccount = accounts.customers[trialOwner];
    if (!ownerAccount) {
        return res.status(404).json({ success: false, message: 'Akun Administrator trial belum terkonfigurasi!' });
    }

    // 1. Ambil jatah limit maksimal dari admin
    const maxLimit = parseInt(ownerAccount.maxUserLimit) || 10;

    // 2. Hitung jumlah user trial yang sudah ada
    const existingPerm = permissions.filter(p => p.createdBy === trialOwner);
    const existingPend = pendingVouchers.filter(pv => pv.createdBy === trialOwner);
    const totalTrialExist = existingPerm.length + existingPend.length;

    if (totalTrialExist >= maxLimit) {
        return res.status(400).json({ 
            success: false, 
            message: `Kuota trial perangkat sudah penuh (Maksimal ${maxLimit} perangkat)!` 
        });
    }

    // 3. Ambil penanda utama yang diatur Admin di backend (default: TrialUser)
    let penandaAdmin = "TrialUser";
    if (ownerAccount.allowedUsers && ownerAccount.allowedUsers.length > 0) {
        penandaAdmin = ownerAccount.allowedUsers[0]; 
    }

    // 4. GENERATE USERNAME ACAK SUPAYA TIDAK BENTROK DI MIKROTIK
    // Contoh Hasil: trial-a8f2k9, trial-7x9p2m
    const randomSuffix = crypto.randomBytes(3).toString('hex'); 
    const generatedUsername = `trial-${randomSuffix}`;
    
    const randomPassword = Math.floor(100000 + Math.random() * 900000).toString(); 
    const profileName = (ownerAccount.allowedProfiles && ownerAccount.allowedProfiles.length > 0) 
        ? ownerAccount.allowedProfiles[0] 
        : "Limited";
    
    // Format Komentar Tetap Rapi Sesuai Aturan Admin: Penanda | Devices X
    const nextIndex = totalTrialExist + 1;
    const commentLabel = `${penandaAdmin} | Devices ${nextIndex}`;

    const newTrialVoucher = {
        id: crypto.randomBytes(8).toString('hex'),
        createdBy: trialOwner,
        name: generatedUsername,
        password: randomPassword,
        profile: profileName,
        comment: commentLabel,
        status: 'pending', 
        statusLock: 'active',
        macAddress: mac || '',
        createdAt: dapatkanWaktuWIB().toISOString()
    };

    // Kirim perintah insert ke RouterOS via executionQueue
    executionQueue.push({
        action: 'insert',
        name: generatedUsername,
        password: randomPassword,
        profile: profileName,
        comment: commentLabel
    });

    // Simpan ke pendingVouchers (Temporary List)
    pendingVouchers.push(newTrialVoucher);
    savePendingVouchers();

    writeSystemLog("HOTSPOT-TRIAL", "AUTO-CREATE-TRIAL-TEMPORARY", {
        username: generatedUsername,
        password: randomPassword,
        profile: profileName,
        comment: commentLabel,
        limit_maksimal: maxLimit,
        client_mac: mac || 'N/A'
    });

    return res.json({
        success: true,
        username: generatedUsername,
        password: randomPassword,
        profile: profileName,
        comment: commentLabel
    });
});

// ================= CRON TRIGGER (AUTOMATIC CLEANUP 60 MENIT) =================
app.get('/api/cron/debian-trigger', (req, res) => {
    const sekarangWIB = dapatkanWaktuWIB();
    let totalExpiredCustomer = 0; let totalPendingTimeout = 0;
    
    for (let cName in accounts.customers) {
        if (cekApakahCustomerExpired(cName)) {
            const targetVouchers = permissions.filter(v => v.createdBy === cName);
            for (let vch of targetVouchers) {
                if (!executionQueue.some(q => q.name === vch.name && q.action === 'disable')) {
                    executionQueue.push({ action: 'disable', name: vch.name, reason: 'CUSTOMER-EXPIRED', owner: cName });
                    totalExpiredCustomer++;
                }
            }
        }
    }

    let tetapPending = [];
    for (const pv of pendingVouchers) {
        const owner = accounts.customers[pv.createdBy];
        let batasMs = 60 * 60 * 1000; 
        if (owner && owner.waktuTungguNilai) {
            let n = parseInt(owner.waktuTungguNilai);
            if (owner.waktuTungguSatuan === 'jam') batasMs = n * 60 * 60 * 1000;
            else if (owner.waktuTungguSatuan === 'menit') batasMs = n * 60 * 1000;
        }
        
        if (sekarangWIB - new Date(pv.createdAt) > batasMs) {
            if (!executionQueue.some(q => q.name === pv.name && q.action === 'kick_then_delete')) {
                executionQueue.push({ action: 'kick_then_delete', name: pv.name, reason: 'PENDING-TIMEOUT', owner: pv.createdBy });
                totalPendingTimeout++;
            }
        } else { tetapPending.push(pv); }
    }
    pendingVouchers = tetapPending; savePendingVouchers();
    
    if (totalExpiredCustomer > 0 || totalPendingTimeout > 0) {
        writeSystemLog("CRON-SYSTEM", "CRON-TRIGGER-ACTIVITY", { expired_customers_action: totalExpiredCustomer, pending_timeouts_action: totalPendingTimeout });
    }
    res.json({ success: true, vouchersAddedToQueue: totalExpiredCustomer + totalPendingTimeout });
});

// ================= USER MANAGER VOUCHER SYSTEM =================
app.post('/api/usermanager/list', async (req, res) => {
    const session = accounts.tokens[req.body.token]; if (!session) return res.status(403).json({ success: false });
    let perm = (session.role === 'admin') ? permissions : permissions.filter(p => p.createdBy === session.username);
    let pend = (session.role === 'admin') ? pendingVouchers : pendingVouchers.filter(p => p.createdBy === session.username);
    res.json({ success: true, permanent: perm.map(v => ({ ...v, isOwnerExpired: cekApakahCustomerExpired(v.createdBy) })), pending: pend });
});

app.post('/api/usermanager/add', async (req, res) => {
    const { token, name, password, profile, comment, selectedRule, customCommentSuffix, isEditMode, oldName, targetCustomer } = req.body;
    const session = accounts.tokens[token]; if (!session) return res.status(403).json({ message: 'Akses ditolak' });
    
    let finalProfile = profile || 'default'; let pembuatVoucher = (session.role === 'admin' && targetCustomer) ? targetCustomer : session.username;
    if (session.role !== 'admin' && cekApakahCustomerExpired(session.username)) return res.json({ success: false, message: 'Gagal! Akun Anda diisolir.' });

    const dataOwner = accounts.customers[pembuatVoucher];
    if (dataOwner) {
        if (session.role === 'admin' && cekApakahCustomerExpired(pembuatVoucher)) return res.json({ success: false, message: 'Gagal! Customer target sedang expired.' });
        const totalVchExist = permissions.filter(p => p.createdBy === pembuatVoucher).length + pendingVouchers.filter(pv => pv.createdBy === pembuatVoucher).length;
        if (totalVchExist >= (parseInt(dataOwner.maxUserLimit) || 5) && String(isEditMode) !== "true") {
            return res.json({ success: false, message: 'Gagal! Jumlah jatah limit maksimal perangkat sudah penuh.' });
        }
    }

    let ruleText = (selectedRule || '').replace(/standard\s*\|\s*/gi, '').replace(/standard/gi, '').trim();
    let suffixText = (customCommentSuffix || comment || '').replace(/standard\s*\|\s*/gi, '').replace(/standard/gi, '').trim();
    
    if (suffixText.includes('|')) {
        let belahan = suffixText.split('|');
        if (!ruleText) ruleText = belahan[0].trim();
        suffixText = belahan[1].trim();
    }
    if (!suffixText) suffixText = "user 1";
    if (!ruleText) ruleText = "user";
    
    let finalComment = session.role === 'admin' && comment ? comment : `${ruleText} | ${suffixText}`.trim();

    const logData = { id: crypto.randomBytes(8).toString('hex'), createdBy: pembuatVoucher, name, password, profile: finalProfile, comment: finalComment, statusLock: 'active', createdAt: dapatkanWaktuWIB().toISOString() };

    if (String(isEditMode) === "true" && oldName) {
        executionQueue.push({ action: 'update', oldName: oldName, name: name, password: password, profile: finalProfile, comment: finalComment });
        permissions = permissions.filter(p => p.name !== oldName); pendingVouchers = pendingVouchers.filter(pv => pv.name !== oldName);
        
        logData.status = 'approved'; 
        permissions.push(logData); 
        savePermissions(); savePendingVouchers();
        writeSystemLog("USERMANAGER-VOUCHER", "VOUCHER-EDIT-DIRECT", logData);
        return res.json({ success: true, message: 'Voucher berhasil diedit langsung ke MikroTik!' });
    }

    executionQueue.push({ action: 'insert', name, password, profile: finalProfile, comment: finalComment });
    if (session.role === 'admin') { 
        logData.status = 'approved'; permissions.push(logData); savePermissions(); 
        writeSystemLog("USERMANAGER-VOUCHER", "VOUCHER-CREATE-ADMIN", logData);
    } else { 
        logData.status = 'pending'; pendingVouchers.push(logData); savePendingVouchers(); 
        writeSystemLog("USERMANAGER-VOUCHER", "VOUCHER-CREATE-CUSTOMER-PENDING", logData);
    }
    res.json({ success: true, message: 'Voucher dimasukkan ke antrean input MikroTik!' });
});

app.post('/api/usermanager/disable', async (req, res) => {
    const { token, username } = req.body; const session = accounts.tokens[token]; if (!session) return res.status(403).json({ success: false });
    executionQueue.push({ action: 'disable', name: username, reason: 'MANUAL-DISABLE', owner: session.username });
    let idx = permissions.findIndex(p => p.name === username); if (idx !== -1) { permissions[idx].statusLock = 'disabled'; savePermissions(); }
    writeSystemLog("USERMANAGER-VOUCHER", "VOUCHER-DISABLE-MANUAL", { operator: session.username, target_voucher: username });
    res.json({ success: true, message: `Voucher "${username}" dinonaktifkan!` });
});

app.post('/api/usermanager/enable', async (req, res) => {
    const { token, username } = req.body; const session = accounts.tokens[token]; if (!session) return res.status(403).json({ success: false });
    executionQueue.push({ action: 'enable', name: username, owner: session.username });
    let idx = permissions.findIndex(p => p.name === username); if (idx !== -1) { permissions[idx].statusLock = 'active'; savePermissions(); }
    writeSystemLog("USERMANAGER-VOUCHER", "VOUCHER-ENABLE-MANUAL", { operator: session.username, target_voucher: username });
    res.json({ success: true, message: `Voucher "${username}" diaktifkan kembali!` });
});

app.post('/api/usermanager/delete', async (req, res) => {
    const { token, username } = req.body; const session = accounts.tokens[token]; if (!session) return res.status(403).json({ success: false });
    executionQueue.unshift({ action: 'kick_then_delete', name: username, reason: 'MANUAL-DELETE' });
    permissions = permissions.filter(p => p.name !== username); pendingVouchers = pendingVouchers.filter(pv => pv.name !== username);
    savePermissions(); savePendingVouchers(); 
    writeSystemLog("USERMANAGER-VOUCHER", "VOUCHER-DELETE-MANUAL", { operator: session.username, target_voucher: username });
    res.json({ success: true, message: "Sukses masuk antrean hapus total!" });
});

app.post('/api/admin/approve-voucher', (req, res) => {
    const { token, id, action } = req.body; const session = accounts.tokens[token]; if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    const idx = pendingVouchers.findIndex(pv => pv.name === id || pv.id === id); if (idx === -1) return res.json({ success: false, message: 'Data tidak ditemukan!' }); const voucher = pendingVouchers[idx];
    if (action === 'reject') { 
        pendingVouchers = pendingVouchers.filter(pv => pv.name !== voucher.name); savePendingVouchers(); 
        executionQueue = executionQueue.filter(q => !(q.name === voucher.name && q.action === 'insert'));
        executionQueue.unshift({ action: 'kick_then_delete', name: voucher.name, reason: 'REJECTED-BY-ADMIN', owner: voucher.createdBy });
        writeSystemLog("USERMANAGER-VOUCHER", "VOUCHER-REJECTED-BY-ADMIN", { voucher_name: voucher.name, owner: voucher.createdBy, mikrotik_queued: 'kick_then_delete' });
        return res.json({ success: true, message: `Voucher "${voucher.name}" ditolak dan dimasukkan ke antrean hapus MikroTik!` }); 
    }
    if (action === 'approve') {
        executionQueue.push({ action: 'insert', name: voucher.name, password: voucher.password, profile: voucher.profile, comment: voucher.comment });
        voucher.status = 'approved'; permissions.push(voucher); pendingVouchers = pendingVouchers.filter(pv => pv.name !== voucher.name); savePermissions(); savePendingVouchers();
        writeSystemLog("USERMANAGER-VOUCHER", "VOUCHER-APPROVED-BY-ADMIN", voucher);
        return res.json({ success: true, message: `Voucher "${voucher.name}" disetujui!` });
    }
});

// ================= TELEMETRY LAYER =================
app.post('/api/mikrotik/login', (req, res) => {
    const { username, ip, mac, device, comment, used, sisa, used_bytes, rate, rx_rate, tx_rate, speed, speed_bps } = req.body;
    if (!mac || !username) return res.status(400).send('Bad Request');
    const cleanMac = mac.toUpperCase().replace(/:/g, '');
    const nowDate = dapatkanWaktuWIB();
    const aerospaceIso = nowDate.toISOString();
    macHistory[cleanMac] = { mac, username, device_name: device || 'Unknown Device', last_login: aerospaceIso };
    saveMacHistory();

    const key = `${username}_${mac.replace(/:/g, '')}`;
    const prevDevice = db.devices[key];
    const kalkulasiBytes = used_bytes !== undefined ? parseInt(used_bytes, 10) : parseTrafficStringToBytes(used);

    let computedSpeedBps = 0;
    if (speed_bps !== undefined) computedSpeedBps = parseSpeedToBps(speed_bps);
    else if (speed !== undefined) computedSpeedBps = parseSpeedToBps(speed);
    else if (rate !== undefined) computedSpeedBps = parseSpeedToBps(rate);
    else if (rx_rate !== undefined || tx_rate !== undefined) {
        computedSpeedBps = parseSpeedToBps(rx_rate) + parseSpeedToBps(tx_rate);
    } else if (prevDevice && prevDevice.last_activity && prevDevice.used_bytes !== undefined) {
        const dtSec = (nowDate.getTime() - new Date(prevDevice.last_activity).getTime()) / 1000;
        const deltaBytes = kalkulasiBytes - (parseInt(prevDevice.used_bytes, 10) || 0);
        if (dtSec > 0.5 && dtSec <= 600 && deltaBytes > 0) {
            computedSpeedBps = Math.round((deltaBytes * 8) / dtSec);
        }
    }

    db.devices[key] = {
        key, mac, username, ip: ip || '-',
        device_name: device || 'Unknown',
        identity: comment || "Hotspot",
        used_bytes: kalkulasiBytes,
        used: used || formatTrafficBytes(kalkulasiBytes),
        sisa_kuota: sisa || 'Unlimited',
        speed_bps: computedSpeedBps,
        status: 'online',
        last_activity: aerospaceIso,
        history: prevDevice ? prevDevice.history : []
    };
    if (db.devices[key].history.length === 0 || db.devices[key].history[db.devices[key].history.length - 1].logout_time !== null) {
        db.devices[key].history.push({ login_time: aerospaceIso, logout_time: null, ip: ip || '-' });
    }
    queueSaveDb();
    
    writeSystemLog("MIKROTIK-TELEMETRY", "GAWAI-LOGIN-HOTSPOT", {
        username: username,
        mac_address: mac,
        ip_address: ip || '-',
        perangkat: device || 'Unknown',
        identity: comment || 'Hotspot'
    });
    res.send('OK');
});

app.post('/api/mikrotik/logout', (req, res) => {
    const { username, mac, used_bytes } = req.body; let targetKey = mac ? `${username}_${mac.replace(/:/g, '')}` : null;
    if (targetKey && db.devices[targetKey]) { 
        db.devices[targetKey].status = 'offline';
        db.devices[targetKey].speed_bps = 0;
        if (used_bytes !== undefined && used_bytes !== null) {
            let totalBytes = parseInt(used_bytes, 10) || 0;
            db.devices[targetKey].used_bytes = totalBytes;
            db.devices[targetKey].used = formatTrafficBytes(totalBytes);
        } 
        const lastIdx = db.devices[targetKey].history.length - 1; if (lastIdx >= 0 && !db.devices[targetKey].history[lastIdx].logout_time) { db.devices[targetKey].history[lastIdx].logout_time = dapatkanWaktuWIB().toISOString(); } 
        queueSaveDb(); 
        
        writeSystemLog("MIKROTIK-TELEMETRY", "GAWAI-LOGOUT-HOTSPOT", {
            username: username,
            mac_address: mac,
            total_terpakai: db.devices[targetKey].used
        });
    } 
    res.send('OK');
});

const SPEEDTEST_PAYLOAD = Buffer.alloc(8 * 1024 * 1024, 0x5A);
app.get('/api/network/speedtest', (req, res) => {
    const reqBytes = parseInt(req.query.bytes, 10) || (2 * 1024 * 1024);
    const bytes = Math.min(SPEEDTEST_PAYLOAD.length, Math.max(128 * 1024, reqBytes));
    res.set({
        'Content-Type': 'application/octet-stream',
        'Content-Length': String(bytes),
        'Cache-Control': 'no-store, no-cache, must-revalidate, private',
        'Pragma': 'no-cache'
    });
    res.send(SPEEDTEST_PAYLOAD.subarray(0, bytes));
});

// ================= MONITOR HOST DEBIAN 13 & DOCKER ENGINE =================
let prevHostCpuSnap = null;
let lastHostCpuPercent = 0;

function readFirstExistingFile(paths) {
    for (const p of paths) {
        try {
            if (fs.existsSync(p)) return fs.readFileSync(p, 'utf8');
        } catch (e) {}
    }
    return null;
}

function readCpuTimesSample() {
    const procStat = readFirstExistingFile(['/host/proc/stat', '/proc/stat']);
    if (procStat) {
        const firstLine = procStat.split('\n').find(l => l.startsWith('cpu '));
        if (firstLine) {
            const nums = firstLine.trim().split(/\s+/).slice(1).map(n => parseInt(n, 10) || 0);
            if (nums.length >= 4) {
                const idle = (nums[3] || 0) + (nums[4] || 0);
                const total = nums.reduce((a, b) => a + b, 0);
                return { idle, total };
            }
        }
    }
    const cpus = os.cpus() || [];
    let idle = 0;
    let total = 0;
    cpus.forEach(c => {
        const t = c.times;
        idle += t.idle;
        total += t.user + t.nice + t.sys + t.idle + t.irq;
    });
    return { idle, total };
}

function sampleHostCpuPercent() {
    const cur = readCpuTimesSample();
    if (prevHostCpuSnap) {
        const totalDiff = cur.total - prevHostCpuSnap.total;
        const idleDiff = cur.idle - prevHostCpuSnap.idle;
        if (totalDiff > 0) {
            const pct = ((totalDiff - idleDiff) / totalDiff) * 100;
            lastHostCpuPercent = Math.max(0, Math.min(100, Number(pct.toFixed(1))));
        }
    }
    prevHostCpuSnap = cur;
    return lastHostCpuPercent;
}

prevHostCpuSnap = readCpuTimesSample();
setTimeout(sampleHostCpuPercent, 450);
setInterval(sampleHostCpuPercent, 2500);

function getHostOsRelease() {
    const raw = readFirstExistingFile([
        '/host/etc/os-release',
        '/host/fs/etc/os-release',
        '/host/fs/usr/lib/os-release',
        '/etc/os-release',
        '/usr/lib/os-release'
    ]);
    let prettyName = `${os.type()} ${os.release()}`;
    let versionId = '';
    if (raw) {
        const prettyMatch = raw.match(/^PRETTY_NAME=["']?([^"'\n]+)["']?/m);
        const verMatch = raw.match(/^VERSION_ID=["']?([^"'\n]+)["']?/m);
        if (prettyMatch) prettyName = prettyMatch[1].trim();
        if (verMatch) versionId = verMatch[1].trim();
    }
    const hostNameRaw = readFirstExistingFile(['/host/etc/hostname', '/host/fs/etc/hostname']);
    const hostname = (hostNameRaw ? hostNameRaw.trim() : '') || os.hostname();
    const uptimeRaw = readFirstExistingFile(['/host/proc/uptime', '/proc/uptime']);
    const hostUptimeSec = uptimeRaw ? (parseFloat(uptimeRaw.trim().split(/\s+/)[0]) || os.uptime()) : os.uptime();
    const loadRaw = readFirstExistingFile(['/host/proc/loadavg', '/proc/loadavg']);
    const loadAvg = loadRaw
        ? loadRaw.trim().split(/\s+/).slice(0, 3).map(v => Number(parseFloat(v).toFixed(2)) || 0)
        : os.loadavg().map(v => Number(v.toFixed(2)));
    return {
        prettyName,
        versionId,
        hostname,
        kernel: os.release(),
        arch: os.arch(),
        uptimeSec: Math.floor(hostUptimeSec),
        uptimeFormatted: formatDurationReadable(hostUptimeSec * 1000),
        loadAvg
    };
}

function getHostMemoryStats() {
    const memRaw = readFirstExistingFile(['/host/proc/meminfo', '/proc/meminfo']);
    if (memRaw) {
        const totalMatch = memRaw.match(/^MemTotal:\s+(\d+)\s+kB/m);
        const availMatch = memRaw.match(/^MemAvailable:\s+(\d+)\s+kB/m);
        const freeMatch = memRaw.match(/^MemFree:\s+(\d+)\s+kB/m);
        const buffersMatch = memRaw.match(/^Buffers:\s+(\d+)\s+kB/m);
        const cachedMatch = memRaw.match(/^Cached:\s+(\d+)\s+kB/m);
        if (totalMatch) {
            const totalBytes = parseInt(totalMatch[1], 10) * 1024;
            let availableBytes = 0;
            if (availMatch) {
                availableBytes = parseInt(availMatch[1], 10) * 1024;
            } else {
                const freeKb = freeMatch ? parseInt(freeMatch[1], 10) : 0;
                const bufKb = buffersMatch ? parseInt(buffersMatch[1], 10) : 0;
                const cacheKb = cachedMatch ? parseInt(cachedMatch[1], 10) : 0;
                availableBytes = (freeKb + bufKb + cacheKb) * 1024;
            }
            const usedBytes = Math.max(0, totalBytes - availableBytes);
            const usedPercent = totalBytes > 0 ? Number(((usedBytes / totalBytes) * 100).toFixed(1)) : 0;
            return { totalBytes, usedBytes, availableBytes, usedPercent };
        }
    }
    const totalBytes = os.totalmem();
    const availableBytes = os.freemem();
    const usedBytes = Math.max(0, totalBytes - availableBytes);
    const usedPercent = totalBytes > 0 ? Number(((usedBytes / totalBytes) * 100).toFixed(1)) : 0;
    return { totalBytes, usedBytes, availableBytes, usedPercent };
}

function getHostDiskStats() {
    const targetMount = fs.existsSync('/host/fs') ? '/host/fs' : '/';
    if (typeof fs.statfsSync === 'function') {
        try {
            const st = fs.statfsSync(targetMount);
            const bsize = Number(st.bsize || st.frsize || 4096);
            const totalBytes = Number(st.blocks) * bsize;
            const freeBytes = Number(st.bavail !== undefined ? st.bavail : st.bfree) * bsize;
            const usedBytes = Math.max(0, totalBytes - freeBytes);
            const usedPercent = totalBytes > 0 ? Number(((usedBytes / totalBytes) * 100).toFixed(1)) : 0;
            return Promise.resolve({
                mountPoint: targetMount === '/host/fs' ? '/ (Host Debian)' : '/',
                totalBytes,
                usedBytes,
                freeBytes,
                usedPercent
            });
        } catch (e) {}
    }
    return new Promise((resolve) => {
        execFile('df', ['-kP', targetMount], { timeout: 2000 }, (err, stdout) => {
            if (err || !stdout) {
                return resolve({ mountPoint: '/', totalBytes: 0, usedBytes: 0, freeBytes: 0, usedPercent: 0 });
            }
            const lines = stdout.trim().split('\n');
            const dataLine = lines[lines.length - 1] || '';
            const cols = dataLine.trim().split(/\s+/);
            const totalBytes = (parseInt(cols[1], 10) || 0) * 1024;
            const usedBytes = (parseInt(cols[2], 10) || 0) * 1024;
            const freeBytes = (parseInt(cols[3], 10) || 0) * 1024;
            const usedPercent = totalBytes > 0 ? Number(((usedBytes / totalBytes) * 100).toFixed(1)) : 0;
            resolve({
                mountPoint: targetMount === '/host/fs' ? '/ (Host Debian)' : '/',
                totalBytes,
                usedBytes,
                freeBytes,
                usedPercent
            });
        });
    });
}

function dockerSocketRequest(apiPath, timeoutMs = 5000, method = 'GET') {
    return new Promise((resolve, reject) => {
        if (!fs.existsSync('/var/run/docker.sock')) {
            return reject(new Error('NO_DOCKER_SOCKET'));
        }
        const req = http.request({ socketPath: '/var/run/docker.sock', path: apiPath, method }, (res) => {
            const chunks = [];
            res.on('data', c => chunks.push(c));
            res.on('end', () => {
                const raw = Buffer.concat(chunks).toString('utf8').trim();
                if (res.statusCode >= 400) {
                    let msg = `Docker API ${res.statusCode}`;
                    try { const j = JSON.parse(raw); if (j && j.message) msg = j.message; } catch (e) {}
                    return reject(new Error(msg));
                }
                if (!raw) return resolve({ ok: true, statusCode: res.statusCode });
                try { resolve(JSON.parse(raw)); } catch (e) { resolve({ ok: true, raw }); }
            });
        });
        req.setTimeout(timeoutMs, () => {
            req.destroy(new Error('DOCKER_TIMEOUT'));
        });
        req.on('error', reject);
        req.end();
    });
}

function formatDockerPorts(portsArr) {
    if (!Array.isArray(portsArr) || portsArr.length === 0) return '-';
    const unique = new Set();
    portsArr.forEach(p => {
        if (p.PublicPort && p.PrivatePort) {
            unique.add(`${p.PublicPort}->${p.PrivatePort}/${p.Type || 'tcp'}`);
        } else if (p.PrivatePort) {
            unique.add(`${p.PrivatePort}/${p.Type || 'tcp'}`);
        }
    });
    return unique.size > 0 ? Array.from(unique).slice(0, 3).join(', ') : '-';
}

async function getDockerTelemetry() {
    try {
        const [ver, info, containersRaw, imagesRaw] = await Promise.all([
            dockerSocketRequest('/version', 5000),
            dockerSocketRequest('/info', 5000).catch(() => null),
            dockerSocketRequest('/containers/json?all=1', 5000),
            dockerSocketRequest('/images/json', 5000).catch(() => [])
        ]);
        const runningImageIds = new Set();
        const allContainerImageIds = new Set();
        (Array.isArray(containersRaw) ? containersRaw : []).forEach(c => {
            if (c.ImageID) {
                allContainerImageIds.add(c.ImageID);
                if (String(c.State || '').toLowerCase() === 'running') {
                    runningImageIds.add(c.ImageID);
                }
            }
        });

        const containers = (Array.isArray(containersRaw) ? containersRaw : []).map(c => {
            const rawName = Array.isArray(c.Names) && c.Names[0] ? c.Names[0].replace(/^\//, '') : (c.Id || '').slice(0, 12);
            return {
                id: (c.Id || '').slice(0, 12),
                name: rawName,
                image: c.Image || '-',
                imageId: c.ImageID ? String(c.ImageID).replace(/^sha256:/, '').slice(0, 12) : '-',
                state: String(c.State || 'unknown').toLowerCase(),
                status: c.Status || '-',
                ports: formatDockerPorts(c.Ports),
                created: c.Created ? new Date(c.Created * 1000).toISOString() : null
            };
        }).sort((a, b) => {
            if ((a.state === 'running') !== (b.state === 'running')) return a.state === 'running' ? -1 : 1;
            return a.name.localeCompare(b.name);
        });

        const images = (Array.isArray(imagesRaw) ? imagesRaw : []).map(img => {
            const fullId = String(img.Id || '');
            const shortId = fullId.replace(/^sha256:/, '').slice(0, 12);
            const tags = Array.isArray(img.RepoTags) && img.RepoTags.length > 0 ? img.RepoTags : ['<none>:<none>'];
            const inUseByRunning = runningImageIds.has(fullId);
            const inUseByStopped = !inUseByRunning && allContainerImageIds.has(fullId);
            const status = inUseByRunning ? 'active' : (inUseByStopped ? 'stopped-ref' : 'unused');
            return {
                id: shortId,
                tag: tags[0],
                tags,
                sizeBytes: Number(img.Size) || 0,
                created: img.Created ? new Date(img.Created * 1000).toISOString() : null,
                status,
                inUseByRunning,
                inUseByStopped,
                unused: status === 'unused'
            };
        }).sort((a, b) => {
            const rank = { unused: 0, 'stopped-ref': 1, active: 2 };
            if (rank[a.status] !== rank[b.status]) return rank[a.status] - rank[b.status];
            return b.sizeBytes - a.sizeBytes;
        });

        const unusedImages = images.filter(i => i.status === 'unused');
        const stoppedRefImages = images.filter(i => i.status === 'stopped-ref');
        const runningCount = containers.filter(c => c.state === 'running').length;
        return {
            available: true,
            source: 'docker.sock',
            version: ver.Version || (info && info.ServerVersion) || 'Unknown',
            apiVersion: ver.ApiVersion || '-',
            hostOsFromDocker: info && info.OperatingSystem ? info.OperatingSystem : null,
            hostKernelFromDocker: info && info.KernelVersion ? info.KernelVersion : null,
            hostNameFromDocker: info && info.Name ? info.Name : null,
            hostCpusFromDocker: info && info.NCPU ? info.NCPU : null,
            hostMemFromDocker: info && info.MemTotal ? info.MemTotal : null,
            runningCount,
            stoppedCount: containers.length - runningCount,
            totalCount: containers.length,
            containers,
            imagesTotalCount: images.length,
            unusedImagesCount: unusedImages.length,
            unusedImagesBytes: unusedImages.reduce((acc, i) => acc + i.sizeBytes, 0),
            stoppedRefImagesCount: stoppedRefImages.length,
            stoppedRefImagesBytes: stoppedRefImages.reduce((acc, i) => acc + i.sizeBytes, 0),
            images
        };
    } catch (sockErr) {
        return new Promise((resolve) => {
            execFile('docker', ['version', '--format', '{{.Server.Version}}|{{.Server.APIVersion}}'], { timeout: 1500 }, (vErr, vOut) => {
                if (vErr || !vOut) {
                    return resolve({
                        available: false,
                        reason: 'Docker socket (/var/run/docker.sock) belum terpasang pada lingkungan ini.',
                        version: null,
                        apiVersion: null,
                        runningCount: 0,
                        stoppedCount: 0,
                        totalCount: 0,
                        containers: [],
                        imagesTotalCount: 0,
                        unusedImagesCount: 0,
                        unusedImagesBytes: 0,
                        stoppedRefImagesCount: 0,
                        stoppedRefImagesBytes: 0,
                        images: []
                    });
                }
                const [verStr, apiStr] = vOut.trim().split('|');
                execFile('docker', ['ps', '-a', '--format', '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}'], { timeout: 2000 }, (pErr, pOut) => {
                    const containers = !pErr && pOut
                        ? pOut.trim().split('\n').filter(Boolean).map(line => {
                            const [id, name, image, state, status, ports] = line.split('\t');
                            return { id, name, image, state: (state || '').toLowerCase(), status: status || '-', ports: ports || '-' };
                        })
                        : [];
                    const runningCount = containers.filter(c => c.state === 'running').length;
                    resolve({
                        available: true,
                        source: 'docker-cli',
                        version: verStr || 'Unknown',
                        apiVersion: apiStr || '-',
                        runningCount,
                        stoppedCount: containers.length - runningCount,
                        totalCount: containers.length,
                        containers,
                        imagesTotalCount: 0,
                        unusedImagesCount: 0,
                        unusedImagesBytes: 0,
                        stoppedRefImagesCount: 0,
                        stoppedRefImagesBytes: 0,
                        images: []
                    });
                });
            });
        });
    }
}

function describeCronSchedule(expr) {
    const clean = String(expr || '').trim();
    const map = {
        '@reboot': 'Saat komputer menyala',
        '@yearly': 'Sekali setahun (1 Jan)',
        '@annually': 'Sekali setahun (1 Jan)',
        '@monthly': 'Sekali sebulan (Tgl 1)',
        '@weekly': 'Sekali seminggu (Minggu)',
        '@daily': 'Setiap hari (00:00)',
        '@midnight': 'Setiap tengah malam',
        '@hourly': 'Setiap jam (menit 0)'
    };
    if (map[clean]) return map[clean];
    const parts = clean.split(/\s+/);
    if (parts.length !== 5) return clean;
    const [m, h, dom, mon, dow] = parts;
    if (m.startsWith('*/') && h === '*' && dom === '*' && mon === '*' && dow === '*') {
        return `Setiap ${m.slice(2)} menit`;
    }
    if (m === '0' && h.startsWith('*/') && dom === '*' && mon === '*' && dow === '*') {
        return `Setiap ${h.slice(2)} jam`;
    }
    if (/^\d+$/.test(m) && /^\d+$/.test(h) && dom === '*' && mon === '*' && dow === '*') {
        return `Harian pukul ${h.padStart(2, '0')}:${m.padStart(2, '0')}`;
    }
    if (m === '*' && h === '*' && dom === '*' && mon === '*' && dow === '*') {
        return 'Setiap menit';
    }
    return `Jadwal kustom (${clean})`;
}

function parseCrontabContent(rawText, sourceLabel, hasUserColumn, defaultUser = 'root', editable = false) {
    const jobs = [];
    if (!rawText) return jobs;
    const lines = String(rawText).split(/\r?\n/);
    for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        if (/^[A-Za-z_][A-Za-z0-9_]*\s*=/.test(trimmed)) continue;

        if (trimmed.startsWith('@')) {
            const tokens = trimmed.split(/\s+/);
            const schedule = tokens[0];
            if (hasUserColumn && tokens.length >= 3) {
                jobs.push({
                    source: sourceLabel,
                    schedule,
                    scheduleHuman: describeCronSchedule(schedule),
                    user: tokens[1],
                    command: tokens.slice(2).join(' '),
                    editable: false
                });
            } else if (tokens.length >= 2) {
                jobs.push({
                    source: sourceLabel,
                    schedule,
                    scheduleHuman: describeCronSchedule(schedule),
                    user: defaultUser,
                    command: tokens.slice(1).join(' '),
                    editable,
                    rawLine: trimmed
                });
            }
            continue;
        }

        const tokens = trimmed.split(/\s+/);
        if (hasUserColumn && tokens.length >= 7) {
            const schedule = tokens.slice(0, 5).join(' ');
            jobs.push({
                source: sourceLabel,
                schedule,
                scheduleHuman: describeCronSchedule(schedule),
                user: tokens[5],
                command: tokens.slice(6).join(' '),
                editable: false
            });
        } else if (!hasUserColumn && tokens.length >= 6) {
            const schedule = tokens.slice(0, 5).join(' ');
            jobs.push({
                source: sourceLabel,
                schedule,
                scheduleHuman: describeCronSchedule(schedule),
                user: defaultUser,
                command: tokens.slice(5).join(' '),
                editable,
                rawLine: trimmed
            });
        }
    }
    return jobs;
}

function getHostCronJobs() {
    const jobs = [];
    const scannedSources = [];
    const baseRoot = fs.existsSync('/host/fs/etc') ? '/host/fs' : '';

    const systemCrontabPath = path.join(baseRoot || '/', 'etc/crontab');
    if (fs.existsSync(systemCrontabPath)) {
        try {
            const content = fs.readFileSync(systemCrontabPath, 'utf8');
            scannedSources.push('/etc/crontab');
            jobs.push(...parseCrontabContent(content, '/etc/crontab', true));
        } catch (e) {}
    }

    const cronDPath = path.join(baseRoot || '/', 'etc/cron.d');
    if (fs.existsSync(cronDPath)) {
        try {
            const files = fs.readdirSync(cronDPath).filter(f => !f.startsWith('.') && f !== 'README');
            files.forEach(file => {
                const full = path.join(cronDPath, file);
                try {
                    if (fs.statSync(full).isFile()) {
                        scannedSources.push(`/etc/cron.d/${file}`);
                        jobs.push(...parseCrontabContent(fs.readFileSync(full, 'utf8'), `/etc/cron.d/${file}`, true));
                    }
                } catch (e) {}
            });
        } catch (e) {}
    }

    const spoolDir = path.join(baseRoot || '/', 'var/spool/cron/crontabs');
    let spoolReadSuccess = false;
    if (fs.existsSync(spoolDir)) {
        try {
            const users = fs.readdirSync(spoolDir).filter(f => !f.startsWith('.'));
            users.forEach(user => {
                const full = path.join(spoolDir, user);
                try {
                    if (fs.statSync(full).isFile()) {
                        spoolReadSuccess = true;
                        scannedSources.push(`crontab (${user})`);
                        jobs.push(...parseCrontabContent(fs.readFileSync(full, 'utf8'), `crontab (${user})`, false, user, true));
                    }
                } catch (e) {}
            });
        } catch (e) {}
    }

    const periodicMap = [
        { dir: 'etc/cron.hourly', label: 'cron.hourly', schedule: '@hourly' },
        { dir: 'etc/cron.daily', label: 'cron.daily', schedule: '@daily' },
        { dir: 'etc/cron.weekly', label: 'cron.weekly', schedule: '@weekly' },
        { dir: 'etc/cron.monthly', label: 'cron.monthly', schedule: '@monthly' }
    ];
    periodicMap.forEach(item => {
        const dirPath = path.join(baseRoot || '/', item.dir);
        if (fs.existsSync(dirPath)) {
            try {
                const scripts = fs.readdirSync(dirPath).filter(f => !f.startsWith('.') && f !== '0anacron');
                if (scripts.length > 0) scannedSources.push(`/${item.dir}`);
                scripts.forEach(sc => {
                    jobs.push({
                        source: `/${item.dir}`,
                        schedule: item.schedule,
                        scheduleHuman: describeCronSchedule(item.schedule),
                        user: 'root',
                        command: `/${item.dir}/${sc}`
                    });
                });
            } catch (e) {}
        }
    });

    if (!spoolReadSuccess && !baseRoot) {
        return new Promise((resolve) => {
            execFile('crontab', ['-l'], { timeout: 1500 }, (err, stdout) => {
                if (!err && stdout) {
                    scannedSources.push('crontab (current user)');
                    jobs.push(...parseCrontabContent(stdout, 'crontab (user)', false, os.userInfo().username || 'user', true));
                }
                resolve({ jobs, sourcesScanned: scannedSources, totalCount: jobs.length });
            });
        });
    }

    return Promise.resolve({ jobs, sourcesScanned: scannedSources, totalCount: jobs.length });
}

function getCpuSysBaseDir() {
    if (fs.existsSync('/host/cpu/cpu0')) return '/host/cpu';
    if (fs.existsSync('/host/sys/cpu/cpu0')) return '/host/sys/cpu';
    if (fs.existsSync('/host/sys/devices/system/cpu/cpu0')) return '/host/sys/devices/system/cpu';
    if (fs.existsSync('/sys/devices/system/cpu/cpu0')) return '/sys/devices/system/cpu';
    return null;
}

function readTrimmedSysFile(filePath) {
    try {
        if (!fs.existsSync(filePath)) return null;
        return fs.readFileSync(filePath, 'utf8').trim();
    } catch (e) {
        return null;
    }
}

function isHostPid1Accessible() {
    if (!fs.existsSync('/proc/1/cmdline')) return false;
    try {
        const pid1Cmd = fs.readFileSync('/proc/1/cmdline', 'utf8');
        return pid1Cmd.includes('systemd') || pid1Cmd.includes('/sbin/init');
    } catch (e) {
        return false;
    }
}

function execFilePromise(cmd, args, timeoutMs = 4000, stdinText = null) {
    return new Promise((resolve) => {
        const child = execFile(cmd, args, { timeout: timeoutMs }, (err, stdout, stderr) => {
            resolve({
                ok: !err,
                code: err && typeof err.code === 'string' ? err.code : (err ? 1 : 0),
                stdout: (stdout || '').trim(),
                stderr: (stderr || '').trim(),
                error: err ? err.message : null
            });
        });
        if (stdinText !== null && child && child.stdin) {
            try {
                child.stdin.write(stdinText);
                child.stdin.end();
            } catch (e) {}
        }
    });
}

function getHostCpuPowerInfo() {
    const baseDir = getCpuSysBaseDir();
    const cpusOs = os.cpus() || [];
    const cpupowerPaths = [
        '/host/fs/usr/bin/cpupower',
        '/host/fs/usr/sbin/cpupower',
        '/host/fs/bin/cpupower',
        '/usr/bin/cpupower',
        '/usr/sbin/cpupower',
        '/bin/cpupower'
    ];
    const cpupowerInstalled = cpupowerPaths.some(p => {
        try { return fs.existsSync(p); } catch (e) { return false; }
    });

    const coreDetails = [];
    let driver = null;
    let activeGovernor = null;
    let availableGovernors = [];
    let hwMinMhz = null;
    let hwMaxMhz = null;
    let scalingMinMhz = null;
    let scalingMaxMhz = null;
    let activeEpp = null;
    let availableEpp = [];
    let cpufreqSupported = false;

    if (baseDir) {
        let entries = [];
        try {
            entries = fs.readdirSync(baseDir)
                .filter(name => /^cpu\d+$/.test(name))
                .sort((a, b) => parseInt(a.slice(3), 10) - parseInt(b.slice(3), 10));
        } catch (e) {
            entries = [];
        }

        for (const coreName of entries) {
            const cpufreqDir = path.join(baseDir, coreName, 'cpufreq');
            if (!fs.existsSync(cpufreqDir)) continue;
            cpufreqSupported = true;

            if (!driver) driver = readTrimmedSysFile(path.join(cpufreqDir, 'scaling_driver'));
            const coreGov = readTrimmedSysFile(path.join(cpufreqDir, 'scaling_governor'));
            if (!activeGovernor && coreGov) activeGovernor = coreGov;

            if (availableGovernors.length === 0) {
                const availRaw = readTrimmedSysFile(path.join(cpufreqDir, 'scaling_available_governors'));
                if (availRaw) {
                    availableGovernors = availRaw.split(/\s+/).map(g => g.trim()).filter(g => /^[a-z0-9_-]{2,24}$/.test(g));
                }
            }

            const curKhzRaw = readTrimmedSysFile(path.join(cpufreqDir, 'scaling_cur_freq')) || readTrimmedSysFile(path.join(cpufreqDir, 'cpuinfo_cur_freq'));
            const curMhz = curKhzRaw && /^\d+$/.test(curKhzRaw) ? Math.round(parseInt(curKhzRaw, 10) / 1000) : null;

            const minHwKhz = readTrimmedSysFile(path.join(cpufreqDir, 'cpuinfo_min_freq'));
            const maxHwKhz = readTrimmedSysFile(path.join(cpufreqDir, 'cpuinfo_max_freq'));
            const minScKhz = readTrimmedSysFile(path.join(cpufreqDir, 'scaling_min_freq'));
            const maxScKhz = readTrimmedSysFile(path.join(cpufreqDir, 'scaling_max_freq'));

            const cHwMin = minHwKhz && /^\d+$/.test(minHwKhz) ? Math.round(parseInt(minHwKhz, 10) / 1000) : null;
            const cHwMax = maxHwKhz && /^\d+$/.test(maxHwKhz) ? Math.round(parseInt(maxHwKhz, 10) / 1000) : null;
            const cScMin = minScKhz && /^\d+$/.test(minScKhz) ? Math.round(parseInt(minScKhz, 10) / 1000) : null;
            const cScMax = maxScKhz && /^\d+$/.test(maxScKhz) ? Math.round(parseInt(maxScKhz, 10) / 1000) : null;

            if (hwMinMhz === null && cHwMin !== null) hwMinMhz = cHwMin;
            if (hwMaxMhz === null && cHwMax !== null) hwMaxMhz = cHwMax;
            if (scalingMinMhz === null && cScMin !== null) scalingMinMhz = cScMin;
            if (scalingMaxMhz === null && cScMax !== null) scalingMaxMhz = cScMax;

            if (!activeEpp) activeEpp = readTrimmedSysFile(path.join(cpufreqDir, 'energy_performance_preference'));
            if (availableEpp.length === 0) {
                const eppRaw = readTrimmedSysFile(path.join(cpufreqDir, 'energy_performance_available_preferences'));
                if (eppRaw) {
                    availableEpp = eppRaw.split(/\s+/).map(v => v.trim()).filter(v => /^[a-z0-9_-]{2,32}$/.test(v));
                }
            }

            if (coreDetails.length < 32) {
                coreDetails.push({
                    core: coreName,
                    curMhz,
                    governor: coreGov || null,
                    minMhz: cScMin,
                    maxMhz: cScMax
                });
            }
        }
    }

    const coreFreqs = coreDetails.map(c => c.curMhz).filter(v => typeof v === 'number' && v > 0);
    const osFreqs = cpusOs.map(c => Number(c.speed) || 0).filter(v => v > 0);
    const freqSource = coreFreqs.length > 0 ? coreFreqs : osFreqs;

    const currentFreqMhzAvg = freqSource.length > 0
        ? Math.round(freqSource.reduce((a, b) => a + b, 0) / freqSource.length)
        : null;
    const currentFreqMhzMin = freqSource.length > 0 ? Math.min(...freqSource) : null;
    const currentFreqMhzMax = freqSource.length > 0 ? Math.max(...freqSource) : null;

    return {
        available: cpufreqSupported,
        cpufreqSupported,
        cpupowerInstalled,
        driver: driver || (cpufreqSupported ? 'cpufreq' : null),
        activeGovernor,
        availableGovernors,
        currentFreqMhzAvg,
        currentFreqMhzMin,
        currentFreqMhzMax,
        hwMinMhz,
        hwMaxMhz,
        scalingMinMhz,
        scalingMaxMhz,
        activeEpp,
        availableEpp,
        coreCount: coreDetails.length || cpusOs.length || 1,
        cores: coreDetails,
        reason: cpufreqSupported
            ? null
            : 'Driver cpufreq kernel tidak terdeteksi di lingkungan VM/sandbox ini (fitur linux-cpupower aktif otomatis di server fisik Debian 13).'
    };
}

function getHostCpuTemperatureInfo() {
    const hwmonRoots = ['/host/sys/class/hwmon', '/sys/class/hwmon'];
    const thermalRoots = ['/host/sys/class/thermal', '/sys/class/thermal', '/host/sys/devices/virtual/thermal'];
    const sensors = [];
    const seen = new Set();

    const priorityScore = (name, label) => {
        const text = `${name} ${label}`.toLowerCase();
        if (/(coretemp|k10temp|zenpower|x86_pkg_temp|package id|tctl|tdie|cpu-thermal|cpu_thermal)/.test(text)) return 100;
        if (/(cpu|soc|proc|die|pkg)/.test(text)) return 80;
        if (/acpitz/.test(text)) return 60;
        if (/(nvme|iwlwifi|spd|drivetemp|acpi)/.test(text)) return 10;
        return 40;
    };

    for (const rootDir of hwmonRoots) {
        if (!fs.existsSync(rootDir)) continue;
        try {
            const dirs = fs.readdirSync(rootDir).filter(d => /^hwmon\d+$/.test(d));
            for (const d of dirs) {
                const fullDir = path.join(rootDir, d);
                const chipName = readTrimmedSysFile(path.join(fullDir, 'name')) || d;
                let files = [];
                try { files = fs.readdirSync(fullDir); } catch (e) { continue; }
                const tempInputs = files.filter(f => /^temp\d+_input$/.test(f));
                for (const tf of tempInputs) {
                    const idx = tf.match(/^temp(\d+)_input$/)[1];
                    const rawVal = readTrimmedSysFile(path.join(fullDir, tf));
                    if (!rawVal || !/^-?\d+$/.test(rawVal)) continue;
                    const num = parseInt(rawVal, 10);
                    const celsius = Number((num > 1000 ? num / 1000 : num).toFixed(1));
                    if (celsius < 5 || celsius > 140) continue;
                    const label = readTrimmedSysFile(path.join(fullDir, `temp${idx}_label`)) || chipName;
                    const key = `hwmon:${chipName}:${label}:${celsius}`;
                    if (seen.has(key)) continue;
                    seen.add(key);
                    sensors.push({
                        source: chipName,
                        label,
                        celsius,
                        score: priorityScore(chipName, label)
                    });
                }
            }
            if (sensors.length > 0) break;
        } catch (e) {}
    }

    for (const rootDir of thermalRoots) {
        if (!fs.existsSync(rootDir)) continue;
        try {
            const zones = fs.readdirSync(rootDir).filter(z => /^thermal_zone\d+$/.test(z));
            for (const z of zones) {
                const zDir = path.join(rootDir, z);
                const rawVal = readTrimmedSysFile(path.join(zDir, 'temp'));
                if (!rawVal || !/^-?\d+$/.test(rawVal)) continue;
                const num = parseInt(rawVal, 10);
                const celsius = Number((num > 1000 ? num / 1000 : num).toFixed(1));
                if (celsius < 5 || celsius > 140) continue;
                const zType = readTrimmedSysFile(path.join(zDir, 'type')) || z;
                const key = `thermal:${zType}:${celsius}`;
                if (seen.has(key)) continue;
                seen.add(key);
                sensors.push({
                    source: z,
                    label: zType,
                    celsius,
                    score: priorityScore(zType, zType)
                });
            }
            if (sensors.length > 0) break;
        } catch (e) {}
    }

    sensors.sort((a, b) => (b.score - a.score) || (b.celsius - a.celsius));
    if (sensors.length === 0) {
        return {
            available: false,
            celsius: null,
            maxCelsius: null,
            sourceLabel: null,
            statusLevel: 'unavailable',
            sensors: [],
            reason: 'Sensor suhu CPU (hwmon/thermal_zone) tidak tersedia di lingkungan VM/sandbox ini (aktif otomatis di server fisik Debian 13).'
        };
    }

    const primary = sensors[0];
    const cpuOnly = sensors.filter(s => s.score >= 40);
    const maxCelsius = (cpuOnly.length > 0 ? cpuOnly : sensors).reduce((mx, s) => Math.max(mx, s.celsius), primary.celsius);
    const statusLevel = primary.celsius >= 80 ? 'hot' : (primary.celsius >= 65 ? 'warm' : 'normal');

    return {
        available: true,
        celsius: primary.celsius,
        maxCelsius,
        sourceLabel: primary.label === primary.source ? primary.label : `${primary.source} (${primary.label})`,
        statusLevel,
        sensors: sensors.slice(0, 8),
        reason: null
    };
}

app.post('/api/system/host', async (req, res) => {
    const { token } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    }
    try {
        const cpuPercent = sampleHostCpuPercent();
        const osInfo = getHostOsRelease();
        const memory = getHostMemoryStats();
        const [disk, docker] = await Promise.all([getHostDiskStats(), getDockerTelemetry()]);
        const cpupower = getHostCpuPowerInfo();
        const cpuTemp = getHostCpuTemperatureInfo();
        const cpus = os.cpus() || [];

        if (docker.available && docker.hostOsFromDocker && !fs.existsSync('/host/etc/os-release') && !fs.existsSync('/host/fs/etc/os-release')) {
            osInfo.prettyName = docker.hostOsFromDocker;
        }
        if (docker.available && docker.hostKernelFromDocker) {
            osInfo.kernel = docker.hostKernelFromDocker;
        }
        if (docker.available && docker.hostNameFromDocker && !fs.existsSync('/host/etc/hostname')) {
            osInfo.hostname = docker.hostNameFromDocker;
        }

        res.json({
            success: true,
            timestamp: new Date().toISOString(),
            os: osInfo,
            cpu: {
                percent: cpuPercent,
                cores: (docker.available && docker.hostCpusFromDocker) ? docker.hostCpusFromDocker : (cpus.length || 1),
                model: cpus[0] ? cpus[0].model.trim() : 'Linux CPU',
                loadAvg: osInfo.loadAvg,
                temperature: cpuTemp
            },
            memory,
            disk,
            docker,
            cpupower
        });
    } catch (e) {
        res.status(500).json({ success: false, message: e.message });
    }
});

app.post('/api/system/cpupower', async (req, res) => {
    const { token, governor, minFreqMhz, maxFreqMhz, epp } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    }

    const info = getHostCpuPowerInfo();
    if (!info.cpufreqSupported) {
        return res.status(400).json({
            success: false,
            message: info.reason || 'Pengaturan CPU power (linux-cpupower / cpufreq) tidak tersedia pada environment ini.'
        });
    }

    const hasGov = governor !== undefined && governor !== null && String(governor).trim() !== '';
    const hasMin = minFreqMhz !== undefined && minFreqMhz !== null && String(minFreqMhz).trim() !== '';
    const hasMax = maxFreqMhz !== undefined && maxFreqMhz !== null && String(maxFreqMhz).trim() !== '';
    const hasEpp = epp !== undefined && epp !== null && String(epp).trim() !== '';

    if (!hasGov && !hasMin && !hasMax && !hasEpp) {
        return res.status(400).json({ success: false, message: 'Pilih minimal satu pengaturan CPU power untuk diterapkan.' });
    }

    let cleanGov = null;
    if (hasGov) {
        cleanGov = String(governor).trim().toLowerCase();
        if (!/^[a-z0-9_-]{2,24}$/.test(cleanGov) || !info.availableGovernors.includes(cleanGov)) {
            return res.status(400).json({
                success: false,
                message: `Governor "${cleanGov}" tidak didukung oleh CPU host ini.`
            });
        }
    }

    let cleanMinMhz = null;
    let cleanMaxMhz = null;
    if (hasMin) {
        const n = Number(minFreqMhz);
        if (!Number.isFinite(n) || n <= 0) {
            return res.status(400).json({ success: false, message: 'Frekuensi minimum (MHz) tidak valid.' });
        }
        cleanMinMhz = Math.round(n);
        if (info.hwMinMhz !== null && cleanMinMhz < info.hwMinMhz) {
            return res.status(400).json({ success: false, message: `Frekuensi minimum tidak boleh di bawah batas hardware (${info.hwMinMhz} MHz).` });
        }
        if (info.hwMaxMhz !== null && cleanMinMhz > info.hwMaxMhz) {
            return res.status(400).json({ success: false, message: `Frekuensi minimum tidak boleh melebihi batas maksimum hardware (${info.hwMaxMhz} MHz).` });
        }
    }
    if (hasMax) {
        const n = Number(maxFreqMhz);
        if (!Number.isFinite(n) || n <= 0) {
            return res.status(400).json({ success: false, message: 'Frekuensi maksimum (MHz) tidak valid.' });
        }
        cleanMaxMhz = Math.round(n);
        if (info.hwMinMhz !== null && cleanMaxMhz < info.hwMinMhz) {
            return res.status(400).json({ success: false, message: `Frekuensi maksimum tidak boleh di bawah batas minimum hardware (${info.hwMinMhz} MHz).` });
        }
        if (info.hwMaxMhz !== null && cleanMaxMhz > info.hwMaxMhz) {
            return res.status(400).json({ success: false, message: `Frekuensi maksimum tidak boleh melebihi batas hardware (${info.hwMaxMhz} MHz).` });
        }
    }

    const effectiveMin = cleanMinMhz !== null ? cleanMinMhz : info.scalingMinMhz;
    const effectiveMax = cleanMaxMhz !== null ? cleanMaxMhz : info.scalingMaxMhz;
    if (effectiveMin !== null && effectiveMax !== null && effectiveMin > effectiveMax) {
        return res.status(400).json({ success: false, message: `Frekuensi minimum (${effectiveMin} MHz) tidak boleh melebihi frekuensi maksimum (${effectiveMax} MHz).` });
    }

    let cleanEpp = null;
    if (hasEpp) {
        cleanEpp = String(epp).trim().toLowerCase();
        if (info.availableEpp.length === 0) {
            return res.status(400).json({ success: false, message: 'CPU/driver ini tidak mendukung pengaturan Energy Performance Preference (EPP).' });
        }
        if (!/^[a-z0-9_-]{2,32}$/.test(cleanEpp) || !info.availableEpp.includes(cleanEpp)) {
            return res.status(400).json({ success: false, message: `Nilai EPP "${cleanEpp}" tidak didukung oleh driver CPU.` });
        }
    }

    const inContainer = fs.existsSync('/.dockerenv');
    const isRoot = typeof process.getuid === 'function' ? process.getuid() === 0 : false;
    const pid1Ok = isHostPid1Accessible();

    if (inContainer && (!isRoot || !pid1Ok)) {
        return res.status(400).json({
            success: false,
            message: 'Kontainer tidak memiliki akses PID host untuk mengubah cpupower (pastikan pid: "host" & privileged: true pada docker-compose.yml).'
        });
    }
    if (!inContainer && !isRoot) {
        return res.status(400).json({
            success: false,
            message: 'Perubahan linux-cpupower membutuhkan hak akses root pada server Debian 13.'
        });
    }

    let methodUsed = 'linux-cpupower';
    const errors = [];

    if (cleanGov || cleanMinMhz !== null || cleanMaxMhz !== null) {
        const cpupowerArgs = ['frequency-set'];
        if (cleanGov) cpupowerArgs.push('-g', cleanGov);
        if (cleanMaxMhz !== null) cpupowerArgs.push('-u', `${cleanMaxMhz}MHz`);
        if (cleanMinMhz !== null) cpupowerArgs.push('-d', `${cleanMinMhz}MHz`);

        let cmdResult = null;
        if (inContainer) {
            cmdResult = await execFilePromise('nsenter', ['-t', '1', '-m', '-u', '-n', '-i', 'cpupower', ...cpupowerArgs], 6000);
        } else {
            cmdResult = await execFilePromise('cpupower', cpupowerArgs, 6000);
        }

        if (!cmdResult.ok) {
            // Fallback to sysfs writes if cpupower binary is unavailable or failed
            const baseDir = getCpuSysBaseDir();
            let sysfsApplied = false;
            if (baseDir) {
                try {
                    const cpuDirs = fs.readdirSync(baseDir).filter(n => /^cpu\d+$/.test(n));
                    for (const coreName of cpuDirs) {
                        const cpufreqDir = path.join(baseDir, coreName, 'cpufreq');
                        if (!fs.existsSync(cpufreqDir)) continue;
                        if (cleanGov) fs.writeFileSync(path.join(cpufreqDir, 'scaling_governor'), cleanGov);
                        if (cleanMaxMhz !== null) fs.writeFileSync(path.join(cpufreqDir, 'scaling_max_freq'), String(cleanMaxMhz * 1000));
                        if (cleanMinMhz !== null) fs.writeFileSync(path.join(cpufreqDir, 'scaling_min_freq'), String(cleanMinMhz * 1000));
                        sysfsApplied = true;
                    }
                    methodUsed = 'sysfs-cpufreq';
                } catch (e) {
                    errors.push(e.message);
                }
            }
            if (!sysfsApplied) {
                errors.push(cmdResult.stderr || cmdResult.error || 'Gagal menjalankan cpupower frequency-set.');
            }
        }
    }

    if (cleanEpp && errors.length === 0) {
        const baseDir = getCpuSysBaseDir();
        let eppApplied = false;
        if (baseDir) {
            try {
                const cpuDirs = fs.readdirSync(baseDir).filter(n => /^cpu\d+$/.test(n));
                for (const coreName of cpuDirs) {
                    const eppPath = path.join(baseDir, coreName, 'cpufreq', 'energy_performance_preference');
                    if (fs.existsSync(eppPath)) {
                        fs.writeFileSync(eppPath, cleanEpp);
                        eppApplied = true;
                    }
                }
            } catch (e) {
                eppApplied = false;
            }
        }
        if (!eppApplied && inContainer) {
            // Apply via nsenter /bin/sh-free tee per core on host sysfs
            const hostCpuBase = '/sys/devices/system/cpu';
            const coreCount = Math.min(info.coreCount || 1, 64);
            for (let idx = 0; idx < coreCount; idx++) {
                const resTee = await execFilePromise(
                    'nsenter',
                    ['-t', '1', '-m', '-u', '-n', '-i', 'tee', `${hostCpuBase}/cpu${idx}/cpufreq/energy_performance_preference`],
                    2000,
                    cleanEpp
                );
                if (resTee.ok) eppApplied = true;
            }
        }
        if (!eppApplied) {
            errors.push('Gagal menerapkan Energy Performance Preference (EPP).');
        }
    }

    if (errors.length > 0) {
        return res.status(500).json({ success: false, message: errors.join(' ') });
    }

    const updatedInfo = getHostCpuPowerInfo();
    writeSystemLog('SYSTEM-CPUPOWER', 'SET-CPUPOWER', {
        operator: session.username,
        method: methodUsed,
        governor: cleanGov,
        minFreqMhz: cleanMinMhz,
        maxFreqMhz: cleanMaxMhz,
        epp: cleanEpp
    });

    const summaryParts = [];
    if (cleanGov) summaryParts.push(`Governor: ${cleanGov}`);
    if (cleanMinMhz !== null || cleanMaxMhz !== null) {
        summaryParts.push(`Frekuensi: ${updatedInfo.scalingMinMhz || cleanMinMhz || '-'}–${updatedInfo.scalingMaxMhz || cleanMaxMhz || '-'} MHz`);
    }
    if (cleanEpp) summaryParts.push(`EPP: ${cleanEpp}`);

    res.json({
        success: true,
        message: `Pengaturan CPU power berhasil diterapkan (${summaryParts.join(', ')}).`,
        cpupower: updatedInfo
    });
});

app.post('/api/system/docker/action', async (req, res) => {
    const { token, containerId, action } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    }
    const allowedActions = ['stop', 'start', 'restart', 'remove'];
    if (!allowedActions.includes(action)) {
        return res.status(400).json({ success: false, message: 'Aksi Docker tidak valid.' });
    }
    const cleanId = String(containerId || '').trim();
    if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/.test(cleanId)) {
        return res.status(400).json({ success: false, message: 'ID atau nama container tidak valid.' });
    }

    try {
        if (fs.existsSync('/var/run/docker.sock')) {
            const list = await dockerSocketRequest('/containers/json?all=1');
            const found = Array.isArray(list) && list.find(c =>
                (c.Id && c.Id.startsWith(cleanId)) ||
                (Array.isArray(c.Names) && c.Names.some(n => n.replace(/^\//, '') === cleanId))
            );
            if (!found) {
                return res.status(404).json({ success: false, message: `Container "${cleanId}" tidak ditemukan.` });
            }
            const cName = (found.Names && found.Names[0] ? found.Names[0].replace(/^\//, '') : cleanId);
            if (action === 'remove') {
                if (String(found.State || '').toLowerCase() === 'running') {
                    return res.status(400).json({ success: false, message: `Container "${cName}" masih aktif berjalan. Stop terlebih dahulu sebelum menghapus.` });
                }
                await dockerSocketRequest(`/containers/${encodeURIComponent(found.Id)}`, 15000, 'DELETE');
                writeSystemLog('SYSTEM-DOCKER', 'DOCKER-REMOVE', { operator: session.username, container: cName, id: found.Id.slice(0, 12) });
                return res.json({ success: true, message: `Container nonaktif "${cName}" berhasil dihapus.` });
            }
            const query = action === 'stop' || action === 'restart' ? '?t=5' : '';
            await dockerSocketRequest(`/containers/${encodeURIComponent(found.Id)}/${action}${query}`, 15000, 'POST');
            writeSystemLog('SYSTEM-DOCKER', `DOCKER-${action.toUpperCase()}`, { operator: session.username, container: cName, id: found.Id.slice(0, 12) });
            const labelIndo = action === 'stop' ? 'dihentikan' : (action === 'start' ? 'dijalankan' : 'di-restart');
            return res.json({ success: true, message: `Container "${cName}" berhasil ${labelIndo}.` });
        }

        if (action === 'remove') {
            const inspectRes = await execFilePromise('docker', ['inspect', '-f', '{{.State.Running}}', cleanId], 5000);
            if (!inspectRes.ok) {
                return res.status(400).json({ success: false, message: inspectRes.stderr || 'Docker tidak tersedia di lingkungan ini.' });
            }
            if (inspectRes.stdout === 'true') {
                return res.status(400).json({ success: false, message: `Container "${cleanId}" masih aktif berjalan. Stop terlebih dahulu sebelum menghapus.` });
            }
            const rmRes = await execFilePromise('docker', ['rm', cleanId], 15000);
            if (!rmRes.ok) {
                return res.status(400).json({ success: false, message: rmRes.stderr || rmRes.error || 'Gagal menghapus container.' });
            }
            writeSystemLog('SYSTEM-DOCKER', 'DOCKER-REMOVE', { operator: session.username, container: cleanId });
            return res.json({ success: true, message: `Container nonaktif "${cleanId}" berhasil dihapus.` });
        }

        execFile('docker', [action, cleanId], { timeout: 15000 }, (err, stdout, stderr) => {
            if (err) {
                return res.status(400).json({ success: false, message: (stderr || err.message || 'Docker tidak tersedia di lingkungan ini.').trim() });
            }
            writeSystemLog('SYSTEM-DOCKER', `DOCKER-${action.toUpperCase()}`, { operator: session.username, container: cleanId });
            const labelIndo = action === 'stop' ? 'dihentikan' : (action === 'start' ? 'dijalankan' : 'di-restart');
            res.json({ success: true, message: `Container "${cleanId}" berhasil ${labelIndo}.` });
        });
    } catch (e) {
        res.status(500).json({ success: false, message: `Gagal ${action} container: ${e.message}` });
    }
});

app.post('/api/system/docker/cleanup', async (req, res) => {
    const { token, mode } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    }
    const allowedModes = ['containers', 'images', 'all'];
    if (!allowedModes.includes(mode)) {
        return res.status(400).json({ success: false, message: 'Mode pembersihan Docker tidak valid.' });
    }

    req.setTimeout(180000);
    res.setTimeout(180000);

    try {
        let deletedContainers = 0;
        let deletedImages = 0;
        let reclaimedBytes = 0;

        if (fs.existsSync('/var/run/docker.sock')) {
            if (mode === 'containers' || mode === 'all') {
                const cRes = await dockerSocketRequest('/containers/prune', 180000, 'POST');
                deletedContainers = Array.isArray(cRes.ContainersDeleted) ? cRes.ContainersDeleted.length : 0;
                reclaimedBytes += Number(cRes.SpaceReclaimed) || 0;
            }
            if (mode === 'images' || mode === 'all') {
                const pruneFilter = encodeURIComponent(JSON.stringify({ dangling: ['false'] }));
                try {
                    const iRes = await dockerSocketRequest(`/images/prune?filters=${pruneFilter}`, 180000, 'POST');
                    deletedImages = Array.isArray(iRes.ImagesDeleted) ? iRes.ImagesDeleted.filter(item => item && item.Deleted).length : 0;
                    reclaimedBytes += Number(iRes.SpaceReclaimed) || 0;
                } catch (pruneErr) {
                    // Fallback: delete unused images individually so one locked/slow layer doesn't cause total timeout
                    const [imagesRaw, containersRaw] = await Promise.all([
                        dockerSocketRequest('/images/json', 10000),
                        dockerSocketRequest('/containers/json?all=1', 10000)
                    ]);
                    const usedIds = new Set((Array.isArray(containersRaw) ? containersRaw : []).map(c => c.ImageID).filter(Boolean));
                    const unused = (Array.isArray(imagesRaw) ? imagesRaw : []).filter(img => img && img.Id && !usedIds.has(img.Id));
                    for (const img of unused) {
                        try {
                            await dockerSocketRequest(`/images/${encodeURIComponent(img.Id)}`, 60000, 'DELETE');
                            deletedImages += 1;
                            reclaimedBytes += Number(img.Size) || 0;
                        } catch (e) {}
                    }
                    if (deletedImages === 0 && unused.length > 0 && pruneErr.message !== 'DOCKER_TIMEOUT') {
                        throw pruneErr;
                    }
                }
            }
            writeSystemLog('SYSTEM-DOCKER', `DOCKER-CLEANUP-${mode.toUpperCase()}`, {
                operator: session.username,
                deletedContainers,
                deletedImages,
                reclaimedBytes
            });
            const mbSaved = (reclaimedBytes / (1024 * 1024)).toFixed(1);
            const parts = [];
            if (mode === 'containers' || mode === 'all') parts.push(`${deletedContainers} container nonaktif`);
            if (mode === 'images' || mode === 'all') parts.push(`${deletedImages} sisa image tak terpakai`);
            return res.json({
                success: true,
                deletedContainers,
                deletedImages,
                reclaimedBytes,
                message: `Pembersihan Docker selesai: ${parts.join(' & ')} dihapus (hemat ${mbSaved} MB).`
            });
        }

        if (mode === 'containers' || mode === 'all') {
            const cCli = await execFilePromise('docker', ['container', 'prune', '-f'], 180000);
            if (!cCli.ok) {
                return res.status(400).json({ success: false, message: cCli.stderr || 'Docker tidak tersedia di lingkungan ini.' });
            }
        }
        if (mode === 'images' || mode === 'all') {
            const iCli = await execFilePromise('docker', ['image', 'prune', '-a', '-f'], 180000);
            if (!iCli.ok) {
                return res.status(400).json({ success: false, message: iCli.stderr || 'Docker tidak tersedia di lingkungan ini.' });
            }
        }
        writeSystemLog('SYSTEM-DOCKER', `DOCKER-CLEANUP-${mode.toUpperCase()}`, { operator: session.username });
        res.json({ success: true, message: 'Pembersihan Docker selesai dijalankan.' });
    } catch (e) {
        res.status(500).json({ success: false, message: `Gagal membersihkan Docker: ${e.message}` });
    }
});

app.post('/api/system/docker/image/remove', async (req, res) => {
    const { token, imageId } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    }
    const cleanImgId = String(imageId || '').trim().replace(/^sha256:/, '');
    if (!/^[a-fA-F0-9]{12,64}$/.test(cleanImgId)) {
        return res.status(400).json({ success: false, message: 'ID image Docker tidak valid.' });
    }

    req.setTimeout(120000);
    res.setTimeout(120000);

    try {
        if (fs.existsSync('/var/run/docker.sock')) {
            const [imagesRaw, containersRaw] = await Promise.all([
                dockerSocketRequest('/images/json'),
                dockerSocketRequest('/containers/json?all=1')
            ]);
            const foundImg = Array.isArray(imagesRaw) && imagesRaw.find(img =>
                String(img.Id || '').replace(/^sha256:/, '').startsWith(cleanImgId)
            );
            if (!foundImg) {
                return res.status(404).json({ success: false, message: 'Image Docker tidak ditemukan.' });
            }
            const refContainers = (Array.isArray(containersRaw) ? containersRaw : []).filter(c => c.ImageID === foundImg.Id);
            const hasRunning = refContainers.some(c => String(c.State || '').toLowerCase() === 'running');
            if (hasRunning) {
                return res.status(400).json({ success: false, message: 'Image sedang dipakai oleh container yang masih berjalan.' });
            }
            if (refContainers.length > 0) {
                return res.status(400).json({ success: false, message: `Image masih tertahan oleh ${refContainers.length} container nonaktif. Hapus container nonaktif tersebut terlebih dahulu.` });
            }
            await dockerSocketRequest(`/images/${encodeURIComponent(foundImg.Id)}`, 120000, 'DELETE');
            const label = (Array.isArray(foundImg.RepoTags) && foundImg.RepoTags[0]) ? foundImg.RepoTags[0] : cleanImgId.slice(0, 12);
            writeSystemLog('SYSTEM-DOCKER', 'DOCKER-IMAGE-REMOVE', { operator: session.username, image: label, id: cleanImgId.slice(0, 12) });
            return res.json({ success: true, message: `Sisa image "${label}" berhasil dihapus.` });
        }

        const rmImg = await execFilePromise('docker', ['rmi', cleanImgId], 120000);
        if (!rmImg.ok) {
            return res.status(400).json({ success: false, message: rmImg.stderr || 'Docker tidak tersedia di lingkungan ini.' });
        }
        writeSystemLog('SYSTEM-DOCKER', 'DOCKER-IMAGE-REMOVE', { operator: session.username, id: cleanImgId.slice(0, 12) });
        res.json({ success: true, message: `Image ${cleanImgId.slice(0, 12)} berhasil dihapus.` });
    } catch (e) {
        res.status(500).json({ success: false, message: `Gagal menghapus image: ${e.message}` });
    }
});

app.post('/api/system/power', (req, res) => {
    const { token, action, confirm } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    }
    if (action !== 'reboot' && action !== 'poweroff') {
        return res.status(400).json({ success: false, message: 'Aksi power harus reboot atau poweroff.' });
    }
    if (confirm !== 'CONFIRM_POWER_ACTION') {
        return res.status(400).json({ success: false, message: 'Konfirmasi tindakan power diperlukan.' });
    }

    const inContainer = fs.existsSync('/.dockerenv');
    const isRoot = typeof process.getuid === 'function' ? process.getuid() === 0 : false;
    let hostPid1Accessible = false;
    if (fs.existsSync('/proc/1/cmdline')) {
        try {
            const pid1Cmd = fs.readFileSync('/proc/1/cmdline', 'utf8');
            hostPid1Accessible = pid1Cmd.includes('systemd') || pid1Cmd.includes('/sbin/init');
        } catch (e) {}
    }

    if (inContainer && (!isRoot || !hostPid1Accessible)) {
        return res.status(400).json({
            success: false,
            message: 'Kontainer tidak memiliki akses PID host (pastikan docker-compose.yml memakai pid: "host" dan privileged: true pada server Debian 13).'
        });
    }
    const hasBareMetalPower = fs.existsSync('/run/systemd/system') || fs.existsSync('/sbin/reboot') || fs.existsSync('/usr/sbin/reboot');
    if (!inContainer && (!isRoot || !hasBareMetalPower)) {
        return res.status(400).json({
            success: false,
            message: 'Perintah reboot/matikan host hanya tersedia pada server Debian 13 asli (root / Docker Compose privileged).'
        });
    }

    writeSystemLog('SYSTEM-POWER', `HOST-${action.toUpperCase()}`, { operator: session.username, timestamp: new Date().toISOString() });
    const labelMsg = action === 'reboot'
        ? 'Perintah REBOOT dikirim ke Debian 13. Server akan hidup kembali dalam beberapa saat.'
        : 'Perintah SHUTDOWN dikirim ke Debian 13. Komputer sedang dimatikan.';
    res.json({ success: true, message: labelMsg });

    setTimeout(() => {
        if (inContainer) {
            execFile('nsenter', ['-t', '1', '-m', '-u', '-n', '-i', '/bin/systemctl', action], (err) => {
                if (err) {
                    execFile('nsenter', ['-t', '1', '-m', '-u', '-n', '-i', action === 'reboot' ? '/sbin/reboot' : '/sbin/poweroff'], () => {});
                }
            });
        } else {
            execFile('systemctl', [action], (err) => {
                if (err) execFile(action === 'reboot' ? '/sbin/reboot' : '/sbin/poweroff', () => {});
            });
        }
    }, 800);
});

function validateCronScheduleInput(rawSchedule) {
    const clean = String(rawSchedule || '').trim();
    const macros = ['@reboot', '@yearly', '@annually', '@monthly', '@weekly', '@daily', '@midnight', '@hourly'];
    if (macros.includes(clean)) return clean;
    const parts = clean.split(/\s+/);
    if (parts.length !== 5) return null;
    for (const part of parts) {
        if (!/^[a-zA-Z0-9*,/-]{1,32}$/.test(part)) return null;
    }
    return parts.join(' ');
}

function canControlHostCrontab() {
    const inContainer = fs.existsSync('/.dockerenv');
    const isRoot = typeof process.getuid === 'function' ? process.getuid() === 0 : false;
    const pid1Ok = isHostPid1Accessible();
    if (inContainer) {
        const hasHostCrontab = fs.existsSync('/host/fs/usr/bin/crontab') || fs.existsSync('/host/fs/bin/crontab');
        if (!isRoot || !pid1Ok || !hasHostCrontab) {
            return { ok: false, inContainer, message: 'Kontainer tidak memiliki akses ke crontab host Debian 13 (pastikan pid: "host" & privileged: true aktif).' };
        }
        return { ok: true, inContainer };
    }
    const hasBareCrontab = (fs.existsSync('/usr/bin/crontab') || fs.existsSync('/bin/crontab')) && fs.existsSync('/run/systemd/system');
    if (!isRoot || !hasBareCrontab) {
        return { ok: false, inContainer, message: 'Penambahan crontab hanya tersedia pada server Debian 13 asli (tidak tersedia di sandbox/VM ini).' };
    }
    return { ok: true, inContainer };
}

async function readUserCrontabRaw(inContainer, targetUser) {
    const res = inContainer
        ? await execFilePromise('nsenter', ['-t', '1', '-m', '-u', '-n', '-i', 'crontab', '-u', targetUser, '-l'], 4000)
        : await execFilePromise('crontab', ['-u', targetUser, '-l'], 4000);
    if (res.ok) return res.stdout;
    if (/no crontab for/i.test(res.stderr)) return '';
    throw new Error(res.stderr || res.error || 'Gagal membaca crontab user.');
}

async function writeUserCrontabRaw(inContainer, targetUser, content) {
    const normalized = content.endsWith('\n') ? content : `${content}\n`;
    const res = inContainer
        ? await execFilePromise('nsenter', ['-t', '1', '-m', '-u', '-n', '-i', 'crontab', '-u', targetUser, '-'], 4000, normalized)
        : await execFilePromise('crontab', ['-u', targetUser, '-'], 4000, normalized);
    if (!res.ok) {
        throw new Error(res.stderr || res.error || 'Gagal menyimpan crontab baru.');
    }
}

app.post('/api/system/cron', async (req, res) => {
    const { token } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    }
    try {
        const result = await getHostCronJobs();
        res.json({ success: true, ...result });
    } catch (e) {
        res.status(500).json({ success: false, message: e.message });
    }
});

app.post('/api/system/cron/add', async (req, res) => {
    const { token, schedule, command, user, comment } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    }

    const validSchedule = validateCronScheduleInput(schedule);
    if (!validSchedule) {
        return res.status(400).json({
            success: false,
            message: 'Format jadwal cron tidak valid. Gunakan 5 kolom (contoh: "0 3 * * *") atau makro seperti @reboot, @daily, @hourly.'
        });
    }

    const cleanUser = String(user || 'root').trim();
    if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(cleanUser)) {
        return res.status(400).json({ success: false, message: 'Nama user Linux tidak valid.' });
    }

    const rawCmd = String(command || '').trim();
    if (!rawCmd || rawCmd.length > 500 || /[\r\n\0]/.test(rawCmd)) {
        return res.status(400).json({ success: false, message: 'Perintah cron tidak valid (wajib diisi, maksimal 500 karakter, dan satu baris).' });
    }

    const cleanComment = String(comment || '').replace(/[\r\n\0]/g, ' ').trim().slice(0, 120);

    const envCheck = canControlHostCrontab();
    if (!envCheck.ok) {
        return res.status(400).json({ success: false, message: envCheck.message });
    }

    try {
        const existing = await readUserCrontabRaw(envCheck.inContainer, cleanUser);
        const lines = existing ? existing.split(/\r?\n/) : [];
        while (lines.length > 0 && lines[lines.length - 1].trim() === '') lines.pop();
        if (cleanComment) lines.push(`# ${cleanComment}`);
        lines.push(`${validSchedule} ${rawCmd}`);
        await writeUserCrontabRaw(envCheck.inContainer, cleanUser, lines.join('\n'));

        writeSystemLog('SYSTEM-CRON', 'CRON-ADD', {
            operator: session.username,
            user: cleanUser,
            schedule: validSchedule,
            command: rawCmd
        });
        const updated = await getHostCronJobs();
        res.json({
            success: true,
            message: `Cron job baru (${validSchedule}) berhasil ditambahkan ke crontab (${cleanUser}).`,
            ...updated
        });
    } catch (e) {
        res.status(500).json({ success: false, message: `Gagal menambah crontab: ${e.message}` });
    }
});

app.post('/api/system/cron/delete', async (req, res) => {
    const { token, user, rawLine } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    }

    const cleanUser = String(user || 'root').trim();
    if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(cleanUser)) {
        return res.status(400).json({ success: false, message: 'Nama user Linux tidak valid.' });
    }

    const targetLine = String(rawLine || '').trim();
    if (!targetLine || /[\r\n\0]/.test(targetLine)) {
        return res.status(400).json({ success: false, message: 'Entri cron yang akan dihapus tidak valid.' });
    }

    const envCheck = canControlHostCrontab();
    if (!envCheck.ok) {
        return res.status(400).json({ success: false, message: envCheck.message });
    }

    try {
        const existing = await readUserCrontabRaw(envCheck.inContainer, cleanUser);
        const lines = existing ? existing.split(/\r?\n/) : [];
        let removed = false;
        const filtered = lines.filter(l => {
            if (!removed && l.trim() === targetLine) {
                removed = true;
                return false;
            }
            return true;
        });
        if (!removed) {
            return res.status(404).json({ success: false, message: 'Entri crontab tidak ditemukan atau sudah dihapus.' });
        }
        await writeUserCrontabRaw(envCheck.inContainer, cleanUser, filtered.join('\n'));
        writeSystemLog('SYSTEM-CRON', 'CRON-DELETE', { operator: session.username, user: cleanUser, entry: targetLine });
        const updated = await getHostCronJobs();
        res.json({
            success: true,
            message: `Cron job pada crontab (${cleanUser}) berhasil dihapus.`,
            ...updated
        });
    } catch (e) {
        res.status(500).json({ success: false, message: `Gagal menghapus crontab: ${e.message}` });
    }
});

app.post('/api/data/monitor', (req, res) => {
    const { token } = req.body; if (!token || !accounts.tokens[token]) return res.status(403).json({ message: 'Akses ditolak' });
    const session = accounts.tokens[token]; let rules = null; let expiredDate = null; let isExpired = false;
    if (session.role === 'customer') {
        const uData = accounts.customers[session.username];
        if (uData) {
            rules = uData.allowedUsers || [];
            expiredDate = uData.expiredDate || 'Unlimited';
            isExpired = cekApakahCustomerExpired(session.username);
        }
    }
    const nowMs = Date.now();
    let devicesArr = Object.values(db.devices).map(d => {
        const vchLocal = [...permissions, ...pendingVouchers].find(p => p.name.toLowerCase() === d.username.toLowerCase());
        const lastActMs = d.last_activity ? new Date(d.last_activity).getTime() : 0;
        const liveSpeedBps = (d.status === 'online' && lastActMs && (nowMs - lastActMs) <= 120000) ? (Number(d.speed_bps) || 0) : 0;
        return {
            ...d,
            used: d.used_bytes !== undefined ? formatTrafficBytes(d.used_bytes) : (d.used || '0 MB'),
            speed_bps: liveSpeedBps,
            createdBy: vchLocal ? vchLocal.createdBy : 'admin',
            kalkulasi_uptime: hitungTotalUptime(d.history, d.status)
        };
    });
    if (session.role === 'customer' && rules) { 
        devicesArr = devicesArr.filter(d => {
            if (d.createdBy === session.username) return true;
            const namaUserLover = (d.username || '').toLowerCase();
            const komentarLover = (d.identity || '').toLowerCase();
            return rules.some(r => {
                const ruleClean = String(r).toLowerCase().trim();
                if (!ruleClean) return false;
                return namaUserLover.includes(ruleClean) || komentarLover.includes(ruleClean);
            });
        }); 
    }
    const totalUsedBytes = devicesArr.reduce((acc, d) => acc + (parseInt(d.used_bytes || 0, 10) || 0), 0);
    const totalSpeedBps = devicesArr.reduce((acc, d) => acc + (Number(d.speed_bps) || 0), 0);
    res.json({
        activeCount: devicesArr.filter(d => d.status === 'online').length,
        totalDevices: devicesArr.length,
        totalCustomers: session.role === 'admin' ? Object.keys(accounts.customers || {}).length : undefined,
        devices: devicesArr,
        expiredDate,
        isExpired,
        totalUsedBytes,
        totalSpeedBps,
        serverTime: new Date().toISOString(),
        serverStartAnchor: '2020-08-01T00:00:00+07:00'
    });
});

// ================= MIKROTIK DIRECT TELEMETRY (ROUTEROS API & REST v7) =================
const MIKROTIK_DEFAULT_PORTS = {
    'api': 8728,
    'api-ssl': 8729,
    'rest-http': 80,
    'rest-https': 443
};
let mikrotikTrafficHistory = [];
let mikrotikTelemetryCache = { ts: 0, interfaceName: '', payload: null };

function sanitizeMikrotikConfigForClient(cfg = mikrotikConfig) {
    return {
        enabled: Boolean(cfg.enabled),
        mode: ['api', 'api-ssl', 'rest-http', 'rest-https'].includes(cfg.mode) ? cfg.mode : 'api',
        host: String(cfg.host || ''),
        port: parseInt(cfg.port, 10) || MIKROTIK_DEFAULT_PORTS[cfg.mode] || 8728,
        username: String(cfg.username || ''),
        hasPassword: Boolean(cfg.password && String(cfg.password).length > 0),
        wanInterface: String(cfg.wanInterface || 'ether1'),
        swapRxTx: cfg.swapRxTx === undefined ? true : Boolean(cfg.swapRxTx),
        rejectUnauthorized: Boolean(cfg.rejectUnauthorized)
    };
}

function encodeRouterOsLength(len) {
    if (len < 0x80) return Buffer.from([len]);
    if (len < 0x4000) {
        const v = len | 0x8000;
        return Buffer.from([(v >> 8) & 0xFF, v & 0xFF]);
    }
    if (len < 0x200000) {
        const v = len | 0xC00000;
        return Buffer.from([(v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF]);
    }
    if (len < 0x10000000) {
        const v = len | 0xE0000000;
        return Buffer.from([(v >>> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF]);
    }
    return Buffer.from([0xF0, (len >>> 24) & 0xFF, (len >> 16) & 0xFF, (len >> 8) & 0xFF, len & 0xFF]);
}

function encodeRouterOsSentence(words) {
    const chunks = [];
    for (const w of words) {
        const wb = Buffer.from(String(w), 'utf8');
        chunks.push(encodeRouterOsLength(wb.length), wb);
    }
    chunks.push(Buffer.from([0]));
    return Buffer.concat(chunks);
}

function decodeRouterOsLength(buf, offset) {
    if (offset >= buf.length) return null;
    const b0 = buf[offset];
    if ((b0 & 0x80) === 0) return { length: b0, headerBytes: 1 };
    if ((b0 & 0xC0) === 0x80) {
        if (offset + 2 > buf.length) return null;
        return { length: ((b0 & 0x3F) << 8) + buf[offset + 1], headerBytes: 2 };
    }
    if ((b0 & 0xE0) === 0xC0) {
        if (offset + 3 > buf.length) return null;
        return { length: ((b0 & 0x1F) << 16) + (buf[offset + 1] << 8) + buf[offset + 2], headerBytes: 3 };
    }
    if ((b0 & 0xF0) === 0xE0) {
        if (offset + 4 > buf.length) return null;
        return { length: (((b0 & 0x0F) << 24) >>> 0) + (buf[offset + 1] << 16) + (buf[offset + 2] << 8) + buf[offset + 3], headerBytes: 4 };
    }
    if (b0 === 0xF0) {
        if (offset + 5 > buf.length) return null;
        return { length: buf.readUInt32BE(offset + 1), headerBytes: 5 };
    }
    return { length: 0, headerBytes: 1 };
}

function parseRouterOsSentenceWords(words) {
    const type = words[0] || '';
    const data = {};
    for (let i = 1; i < words.length; i++) {
        const w = words[i];
        if (w.startsWith('=')) {
            const eqIdx = w.indexOf('=', 1);
            if (eqIdx !== -1) {
                data[w.slice(1, eqIdx)] = w.slice(eqIdx + 1);
            } else {
                data[w.slice(1)] = '';
            }
        }
    }
    return { type, data };
}

function routerOsApiExecute(cfg, commandsList, timeoutMs = 4200) {
    return new Promise((resolve, reject) => {
        const useSsl = cfg.mode === 'api-ssl';
        const port = parseInt(cfg.port, 10) || (useSsl ? 8729 : 8728);
        let settled = false;
        let rxBuf = Buffer.alloc(0);
        let currentWords = [];
        let currentItems = [];
        let pendingResolve = null;
        let pendingReject = null;

        const socket = useSsl
            ? tls.connect({ host: cfg.host, port, rejectUnauthorized: Boolean(cfg.rejectUnauthorized) })
            : net.createConnection({ host: cfg.host, port });

        const cleanup = () => {
            try { socket.setTimeout(0); } catch (e) {}
            try { socket.destroy(); } catch (e) {}
        };

        const failAll = (err) => {
            if (settled) return;
            settled = true;
            cleanup();
            if (pendingReject) {
                const fn = pendingReject;
                pendingResolve = null;
                pendingReject = null;
                fn(err);
            } else {
                reject(err);
            }
        };

        socket.setTimeout(timeoutMs);
        socket.on('timeout', () => failAll(new Error(`Koneksi ke MikroTik ${cfg.host}:${port} timeout (${timeoutMs}ms). Pastikan layanan API & firewall mengizinkan koneksi.`)));
        socket.on('error', (err) => failAll(new Error(`Gagal terhubung ke MikroTik ${cfg.host}:${port} (${err.code || err.message}).`)));

        const handleSentence = (parsed) => {
            if (!pendingResolve) return;
            if (parsed.type === '!re') {
                currentItems.push(parsed.data);
            } else if (parsed.type === '!done') {
                const resFn = pendingResolve;
                const items = currentItems;
                currentItems = [];
                pendingResolve = null;
                pendingReject = null;
                resFn({ done: parsed.data, items });
            } else if (parsed.type === '!trap' || parsed.type === '!fatal') {
                const rejFn = pendingReject;
                currentItems = [];
                pendingResolve = null;
                pendingReject = null;
                rejFn(new Error(parsed.data.message || `RouterOS mengembalikan error (${parsed.type})`));
            }
        };

        socket.on('data', (chunk) => {
            rxBuf = Buffer.concat([rxBuf, chunk]);
            let offset = 0;
            while (offset < rxBuf.length) {
                const hdr = decodeRouterOsLength(rxBuf, offset);
                if (!hdr) break;
                if (offset + hdr.headerBytes + hdr.length > rxBuf.length) break;
                offset += hdr.headerBytes;
                if (hdr.length === 0) {
                    const parsed = parseRouterOsSentenceWords(currentWords);
                    currentWords = [];
                    handleSentence(parsed);
                } else {
                    currentWords.push(rxBuf.subarray(offset, offset + hdr.length).toString('utf8'));
                    offset += hdr.length;
                }
            }
            if (offset > 0) rxBuf = rxBuf.subarray(offset);
        });

        const sendCmd = (words) => new Promise((res, rej) => {
            if (settled) return rej(new Error('Socket tertutup'));
            currentItems = [];
            pendingResolve = res;
            pendingReject = rej;
            socket.write(encodeRouterOsSentence(words));
        });

        socket.on(useSsl ? 'secureConnect' : 'connect', async () => {
            try {
                const loginRes = await sendCmd([
                    '/login',
                    `=name=${cfg.username}`,
                    `=password=${cfg.password || ''}`
                ]);
                if (loginRes.done && loginRes.done.ret) {
                    const chalBytes = Buffer.from(loginRes.done.ret, 'hex');
                    const digest = crypto.createHash('md5')
                        .update(Buffer.concat([Buffer.from([0]), Buffer.from(cfg.password || '', 'utf8'), chalBytes]))
                        .digest('hex');
                    await sendCmd([
                        '/login',
                        `=name=${cfg.username}`,
                        `=response=00${digest}`
                    ]);
                }

                const outputs = [];
                for (const cmdWords of commandsList) {
                    const res = await sendCmd(cmdWords);
                    outputs.push(res.items);
                }
                try { socket.write(encodeRouterOsSentence(['/quit'])); } catch (e) {}
                settled = true;
                setTimeout(() => { try { socket.end(); socket.destroy(); } catch (e) {} }, 40);
                resolve(outputs);
            } catch (err) {
                failAll(err);
            }
        });
    });
}

function routerOsRestRequest(cfg, method, apiPath, bodyObj = null, timeoutMs = 4200) {
    return new Promise((resolve, reject) => {
        const useHttps = cfg.mode === 'rest-https';
        const port = parseInt(cfg.port, 10) || (useHttps ? 443 : 80);
        const transport = useHttps ? https : http;
        const authToken = Buffer.from(`${cfg.username}:${cfg.password || ''}`, 'utf8').toString('base64');
        const payload = bodyObj ? JSON.stringify(bodyObj) : null;

        const reqOpts = {
            hostname: cfg.host,
            port,
            path: apiPath,
            method,
            timeout: timeoutMs,
            headers: {
                'Authorization': `Basic ${authToken}`,
                'Accept': 'application/json'
            }
        };
        if (useHttps) reqOpts.rejectUnauthorized = Boolean(cfg.rejectUnauthorized);
        if (payload) {
            reqOpts.headers['Content-Type'] = 'application/json';
            reqOpts.headers['Content-Length'] = Buffer.byteLength(payload);
        }

        const req = transport.request(reqOpts, (resp) => {
            const chunks = [];
            resp.on('data', c => chunks.push(c));
            resp.on('end', () => {
                const raw = Buffer.concat(chunks).toString('utf8');
                if (resp.statusCode >= 400) {
                    let errMsg = `HTTP ${resp.statusCode}`;
                    try {
                        const parsedErr = JSON.parse(raw);
                        if (parsedErr && (parsedErr.detail || parsedErr.message)) {
                            errMsg = parsedErr.detail || parsedErr.message;
                        }
                    } catch (e) {}
                    return reject(new Error(`REST API MikroTik error: ${errMsg}`));
                }
                try {
                    resolve(raw ? JSON.parse(raw) : {});
                } catch (e) {
                    reject(new Error('Respon REST API MikroTik bukan JSON valid.'));
                }
            });
        });

        req.on('timeout', () => {
            req.destroy();
            reject(new Error(`REST API MikroTik ${cfg.host}:${port} timeout (${timeoutMs}ms).`));
        });
        req.on('error', (err) => reject(new Error(`Gagal terhubung ke REST API MikroTik ${cfg.host}:${port} (${err.code || err.message}).`)));

        if (payload) req.write(payload);
        req.end();
    });
}

function pickBestMikrotikInterface(interfaces, preferredName) {
    if (!Array.isArray(interfaces) || interfaces.length === 0) return preferredName || 'ether1';
    if (preferredName && interfaces.some(i => i.name === preferredName)) return preferredName;
    const runningList = interfaces.filter(i => i.running && !i.disabled);
    const pppoe = runningList.find(i => /pppoe/i.test(i.name) || /pppoe/i.test(i.type));
    if (pppoe) return pppoe.name;
    const wanNamed = runningList.find(i => /(wan|isp|indihome|biznet|ether1)/i.test(i.name));
    if (wanNamed) return wanNamed.name;
    return (runningList[0] || interfaces[0]).name;
}

function parseMikrotikHealthMetrics(healthRaw) {
    let temperatureCelsius = null;
    let temperatureLabel = '';
    let voltage = null;

    if (Array.isArray(healthRaw)) {
        const tempPriority = ['cpu-temperature', 'temperature', 'board-temperature1', 'board-temperature2', 'sfp-temperature', 'switch-temperature'];
        const tempItems = healthRaw.filter(it => it && typeof it === 'object' && /temp/i.test(String(it.name || '')));
        tempItems.sort((a, b) => {
            const ia = tempPriority.indexOf(String(a.name || '').toLowerCase());
            const ib = tempPriority.indexOf(String(b.name || '').toLowerCase());
            return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
        });
        for (const item of tempItems) {
            const val = parseFloat(String(item.value || '').replace(',', '.'));
            if (!isNaN(val) && val > -40 && val < 150) {
                temperatureCelsius = Number(val.toFixed(1));
                temperatureLabel = String(item.name || 'Sensor').replace(/-/g, ' ');
                break;
            }
        }
        const voltItem = healthRaw.find(it => it && String(it.name || '').toLowerCase() === 'voltage');
        if (voltItem) {
            const v = parseFloat(String(voltItem.value || '').replace(',', '.'));
            if (!isNaN(v)) voltage = Number(v.toFixed(1));
        }
    } else if (healthRaw && typeof healthRaw === 'object') {
        const keys = ['cpu-temperature', 'temperature', 'board-temperature1', 'board-temperature'];
        for (const k of keys) {
            if (healthRaw[k] !== undefined && healthRaw[k] !== '') {
                const val = parseFloat(String(healthRaw[k]).replace(',', '.'));
                if (!isNaN(val) && val > -40 && val < 150) {
                    temperatureCelsius = Number(val.toFixed(1));
                    temperatureLabel = k.replace(/-/g, ' ');
                    break;
                }
            }
        }
        if (healthRaw.voltage !== undefined && healthRaw.voltage !== '') {
            const v = parseFloat(String(healthRaw.voltage).replace(',', '.'));
            if (!isNaN(v)) voltage = Number(v.toFixed(1));
        }
    }

    return {
        temperatureCelsius,
        temperatureLabel,
        temperatureAvailable: temperatureCelsius !== null,
        voltage
    };
}

async function fetchMikrotikRouterSnapshot(cfg, overrideInterface = '') {
    const isRest = cfg.mode === 'rest-http' || cfg.mode === 'rest-https';
    let resourceRaw = {};
    let interfacesRaw = [];
    let trafficRaw = {};
    let healthRaw = null;
    let activeInterface = String(overrideInterface || cfg.wanInterface || '').trim();

    if (isRest) {
        resourceRaw = await routerOsRestRequest(cfg, 'GET', '/rest/system/resource');
        const ifList = await routerOsRestRequest(cfg, 'GET', '/rest/interface');
        interfacesRaw = Array.isArray(ifList) ? ifList : [];
        try {
            healthRaw = await routerOsRestRequest(cfg, 'GET', '/rest/system/health');
        } catch (e) {
            healthRaw = null;
        }
    } else {
        const [resList, ifList] = await routerOsApiExecute(cfg, [
            ['/system/resource/print'],
            ['/interface/print']
        ]);
        resourceRaw = (Array.isArray(resList) && resList[0]) || {};
        interfacesRaw = Array.isArray(ifList) ? ifList : [];
        try {
            const [hList] = await routerOsApiExecute(cfg, [['/system/health/print']]);
            healthRaw = Array.isArray(hList) ? (hList.length > 1 ? hList : (hList[0] || null)) : null;
        } catch (e) {
            healthRaw = null;
        }
    }

    const interfaces = interfacesRaw
        .map(it => ({
            name: String(it.name || ''),
            type: String(it.type || ''),
            running: it.running === true || it.running === 'true',
            disabled: it.disabled === true || it.disabled === 'true',
            rxByte: parseInt(it['rx-byte'] || 0, 10) || 0,
            txByte: parseInt(it['tx-byte'] || 0, 10) || 0,
            comment: String(it.comment || '')
        }))
        .filter(it => it.name);

    activeInterface = pickBestMikrotikInterface(interfaces, activeInterface);

    if (activeInterface) {
        if (isRest) {
            const trRes = await routerOsRestRequest(cfg, 'POST', '/rest/interface/monitor-traffic', {
                interface: activeInterface,
                once: ''
            });
            trafficRaw = Array.isArray(trRes) ? (trRes[0] || {}) : (trRes || {});
        } else {
            const [trList] = await routerOsApiExecute(cfg, [
                ['/interface/monitor-traffic', `=interface=${activeInterface}`, '=once=']
            ]);
            trafficRaw = (Array.isArray(trList) && trList[0]) || {};
        }
    }

    const totalMemory = parseInt(resourceRaw['total-memory'] || 0, 10) || 0;
    const freeMemory = parseInt(resourceRaw['free-memory'] || 0, 10) || 0;
    const usedMemory = Math.max(0, totalMemory - freeMemory);
    const memoryPercent = totalMemory > 0 ? Number(((usedMemory / totalMemory) * 100).toFixed(1)) : 0;
    const cpuLoad = Math.max(0, Math.min(100, parseInt(resourceRaw['cpu-load'] || 0, 10) || 0));
    const healthInfo = parseMikrotikHealthMetrics(healthRaw);
    const rawRxBps = parseInt(trafficRaw['rx-bits-per-second'] || 0, 10) || 0;
    const rawTxBps = parseInt(trafficRaw['tx-bits-per-second'] || 0, 10) || 0;
    const rawRxPps = parseInt(trafficRaw['rx-packets-per-second'] || 0, 10) || 0;
    const rawTxPps = parseInt(trafficRaw['tx-packets-per-second'] || 0, 10) || 0;
    const activeIfaceObj = interfaces.find(i => i.name === activeInterface) || null;
    const rawTotalRxBytes = activeIfaceObj ? activeIfaceObj.rxByte : 0;
    const rawTotalTxBytes = activeIfaceObj ? activeIfaceObj.txByte : 0;
    const swapDir = cfg.swapRxTx === undefined ? true : Boolean(cfg.swapRxTx);

    const downloadBps = swapDir ? rawTxBps : rawRxBps;
    const uploadBps = swapDir ? rawRxBps : rawTxBps;
    const downloadPps = swapDir ? rawTxPps : rawRxPps;
    const uploadPps = swapDir ? rawRxPps : rawTxPps;
    const totalDownloadBytes = swapDir ? rawTotalTxBytes : rawTotalRxBytes;
    const totalUploadBytes = swapDir ? rawTotalRxBytes : rawTotalTxBytes;

    return {
        router: {
            boardName: String(resourceRaw['board-name'] || resourceRaw.platform || 'MikroTik RouterOS'),
            version: String(resourceRaw.version || '-'),
            architecture: String(resourceRaw['architecture-name'] || ''),
            uptime: String(resourceRaw.uptime || '-'),
            cpuLoad,
            cpuCount: parseInt(resourceRaw['cpu-count'] || 1, 10) || 1,
            cpuFrequency: parseInt(resourceRaw['cpu-frequency'] || 0, 10) || 0,
            totalMemoryBytes: totalMemory,
            freeMemoryBytes: freeMemory,
            usedMemoryBytes: usedMemory,
            memoryPercent,
            temperatureCelsius: healthInfo.temperatureCelsius,
            temperatureLabel: healthInfo.temperatureLabel,
            temperatureAvailable: healthInfo.temperatureAvailable,
            voltage: healthInfo.voltage
        },
        activeInterface,
        interfaces,
        traffic: {
            downloadBps,
            uploadBps,
            downloadPps,
            uploadPps,
            totalDownloadBytes,
            totalUploadBytes,
            rxBps: downloadBps,
            txBps: uploadBps,
            rawRxBps,
            rawTxBps,
            swapRxTx: swapDir,
            running: activeIfaceObj ? activeIfaceObj.running : false
        }
    };
}

app.post('/api/admin/mikrotik/config/get', (req, res) => {
    const session = accounts.tokens[req.body.token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    return res.json({ success: true, config: sanitizeMikrotikConfigForClient() });
});

app.post('/api/admin/mikrotik/config/save', async (req, res) => {
    const { token, enabled, mode, host, port, username, password, wanInterface, swapRxTx, rejectUnauthorized, testConnection } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });

    const cleanMode = ['api', 'api-ssl', 'rest-http', 'rest-https'].includes(mode) ? mode : 'api';
    const cleanHost = String(host || '').trim();
    const cleanPort = parseInt(port, 10) || MIKROTIK_DEFAULT_PORTS[cleanMode] || 8728;
    const cleanUser = String(username || '').trim();
    const cleanIface = String(wanInterface || '').trim() || 'ether1';
    const nextEnabled = enabled !== false;
    const nextSwap = swapRxTx === undefined ? (mikrotikConfig.swapRxTx !== false) : Boolean(swapRxTx);

    if (nextEnabled) {
        if (!cleanHost || /[\s/\\?#]/.test(cleanHost)) {
            return res.status(400).json({ success: false, message: 'IP / Hostname MikroTik tidak valid.' });
        }
        if (cleanPort < 1 || cleanPort > 65535) {
            return res.status(400).json({ success: false, message: 'Port harus di antara 1 sampai 65535.' });
        }
        if (!cleanUser) {
            return res.status(400).json({ success: false, message: 'Username login MikroTik wajib diisi.' });
        }
    }

    const nextPassword = (password !== undefined && password !== null && String(password).length > 0)
        ? String(password)
        : (cleanHost === mikrotikConfig.host ? mikrotikConfig.password : String(password || ''));

    const candidateConfig = {
        enabled: nextEnabled,
        mode: cleanMode,
        host: cleanHost,
        port: cleanPort,
        username: cleanUser,
        password: nextPassword,
        wanInterface: cleanIface,
        swapRxTx: nextSwap,
        rejectUnauthorized: Boolean(rejectUnauthorized)
    };

    let testSnapshot = null;
    if (testConnection && nextEnabled) {
        try {
            testSnapshot = await fetchMikrotikRouterSnapshot(candidateConfig, cleanIface);
            if (testSnapshot.activeInterface) {
                candidateConfig.wanInterface = testSnapshot.activeInterface;
            }
        } catch (err) {
            return res.status(400).json({
                success: false,
                message: err.message || 'Gagal terhubung ke MikroTik.'
            });
        }
    }

    mikrotikConfig = candidateConfig;
    mikrotikTrafficHistory = [];
    mikrotikTelemetryCache = { ts: 0, interfaceName: '', payload: null };
    saveMikrotikConfig();
    writeSystemLog('MIKROTIK-CONFIG', 'UPDATE-CONFIG', {
        operator: session.username,
        enabled: mikrotikConfig.enabled,
        mode: mikrotikConfig.mode,
        host: mikrotikConfig.host,
        port: mikrotikConfig.port,
        wanInterface: mikrotikConfig.wanInterface,
        swapRxTx: mikrotikConfig.swapRxTx,
        tested: Boolean(testSnapshot)
    });

    return res.json({
        success: true,
        message: testSnapshot
            ? `Terhubung ke ${testSnapshot.router.boardName} (RouterOS ${testSnapshot.router.version}) · Interface ${testSnapshot.activeInterface}`
            : (nextEnabled ? 'Konfigurasi MikroTik disimpan.' : 'Pantauan langsung MikroTik dinonaktifkan.'),
        config: sanitizeMikrotikConfigForClient(mikrotikConfig),
        snapshot: testSnapshot
    });
});

app.post('/api/admin/mikrotik/router-telemetry', async (req, res) => {
    const { token, interface: reqIface, saveInterface, swapRxTx, saveDirection, force } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });

    const cfgSafe = sanitizeMikrotikConfigForClient(mikrotikConfig);
    if (!mikrotikConfig.enabled || !mikrotikConfig.host || !mikrotikConfig.username) {
        return res.json({
            success: true,
            configured: false,
            connected: false,
            config: cfgSafe,
            history: []
        });
    }

    const chosenInterface = String(reqIface || '').trim() || mikrotikConfig.wanInterface || 'ether1';
    let configDirty = false;
    if (saveInterface && reqIface && chosenInterface !== mikrotikConfig.wanInterface) {
        mikrotikConfig.wanInterface = chosenInterface;
        configDirty = true;
    }
    if (saveDirection && typeof swapRxTx === 'boolean' && swapRxTx !== Boolean(mikrotikConfig.swapRxTx)) {
        mikrotikConfig.swapRxTx = swapRxTx;
        configDirty = true;
    }
    if (configDirty) {
        saveMikrotikConfig();
        mikrotikTrafficHistory = [];
        mikrotikTelemetryCache = { ts: 0, interfaceName: '', payload: null };
    }

    const now = Date.now();
    if (!force && !configDirty && mikrotikTelemetryCache.payload && mikrotikTelemetryCache.interfaceName === chosenInterface && (now - mikrotikTelemetryCache.ts) < 1600) {
        return res.json(mikrotikTelemetryCache.payload);
    }

    try {
        const snap = await fetchMikrotikRouterSnapshot(mikrotikConfig, chosenInterface);
        mikrotikTrafficHistory.push({
            ts: now,
            rxBps: snap.traffic.downloadBps,
            txBps: snap.traffic.uploadBps,
            downloadBps: snap.traffic.downloadBps,
            uploadBps: snap.traffic.uploadBps,
            cpuLoad: snap.router.cpuLoad
        });
        if (mikrotikTrafficHistory.length > 36) {
            mikrotikTrafficHistory = mikrotikTrafficHistory.slice(-36);
        }
        const payload = {
            success: true,
            configured: true,
            connected: true,
            config: sanitizeMikrotikConfigForClient(mikrotikConfig),
            router: snap.router,
            activeInterface: snap.activeInterface,
            interfaces: snap.interfaces,
            traffic: snap.traffic,
            history: mikrotikTrafficHistory,
            fetchedAt: new Date(now).toISOString()
        };
        mikrotikTelemetryCache = { ts: now, interfaceName: chosenInterface, payload };
        return res.json(payload);
    } catch (err) {
        return res.json({
            success: true,
            configured: true,
            connected: false,
            error: err.message || 'Gagal mengambil data dari MikroTik.',
            config: cfgSafe,
            history: mikrotikTrafficHistory
        });
    }
});

// ================= NEXTDNS INTERNET ACTIVITY LOGS PROXY & CUSTOMER API =================
function sanitizeNextdnsConfigForClient(cfg = nextdnsConfig, includeIntegrationKey = false) {
    const out = {
        enabled: Boolean(cfg.enabled),
        hasApiKey: Boolean(cfg.apiKey && String(cfg.apiKey).length > 0),
        profileId: String(cfg.profileId || ''),
        profileName: String(cfg.profileName || '')
    };
    if (includeIntegrationKey) {
        out.customerApiKey = String(cfg.customerApiKey || '');
    }
    return out;
}

function getAssignedCustomerNextdnsList() {
    const list = [];
    for (const [uname, cust] of Object.entries(accounts.customers || {})) {
        if (cust && cust.nextdnsProfileId) {
            list.push({
                username: uname,
                profileId: String(cust.nextdnsProfileId),
                profileName: String(cust.nextdnsProfileName || cust.nextdnsProfileId)
            });
        }
    }
    return list;
}

function isValidNextdnsProfileId(pid) {
    return /^[a-zA-Z0-9_-]{3,32}$/.test(String(pid || '').trim());
}

function timingSafeKeyCompare(a, b) {
    const bufA = Buffer.from(String(a || ''), 'utf8');
    const bufB = Buffer.from(String(b || ''), 'utf8');
    if (!bufA.length || bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

function authorizeNextdnsIntegration(req) {
    const headerApiKey = String(req.headers['x-api-key'] || '').trim();
    const authHeader = String(req.headers.authorization || '').trim();
    const bearer = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
    const candidateToken = String((req.body && req.body.token) || (req.query && req.query.token) || bearer || '').trim();
    const expectedKey = String(process.env.CUSTOMER_NEXTDNS_API_KEY || nextdnsConfig.customerApiKey || '').trim();

    if (expectedKey && (timingSafeKeyCompare(headerApiKey, expectedKey) || timingSafeKeyCompare(bearer, expectedKey))) {
        return { authorized: true, mode: 'api-key', role: 'integration' };
    }
    if (candidateToken && accounts.tokens[candidateToken]) {
        const session = accounts.tokens[candidateToken];
        return { authorized: true, mode: 'session', role: session.role, username: session.username };
    }
    return { authorized: false };
}

function buildCustomerNextdnsGuidePayload(username, custObj) {
    const pid = String((custObj && custObj.nextdnsProfileId) || '').trim();
    const pName = String((custObj && custObj.nextdnsProfileName) || pid).trim();
    if (!pid) {
        return {
            configured: false,
            username,
            profileId: '',
            profileName: '',
            endpoints: null,
            guides: []
        };
    }
    const doh = `https://dns.nextdns.io/${pid}`;
    const dot = `${pid}.dns.nextdns.io`;
    const pState = (parentalConfig && parentalConfig.profiles && parentalConfig.profiles[pid]) ? parentalConfig.profiles[pid] : null;
    const blockedIds = Array.isArray(pState && pState.blockedApps) ? pState.blockedApps : [];
    const blockedAppsSummary = blockedIds
        .map(id => parentalConfig.apps.find(a => a.id === id))
        .filter(Boolean)
        .map(a => ({ id: a.id, name: a.name, category: a.category }));

    return {
        configured: true,
        username,
        profileId: pid,
        profileName: pName,
        parentalControl: {
            blockedApps: blockedAppsSummary,
            customBlockedCount: Array.isArray(pState && pState.customBlockedDomains) ? pState.customBlockedDomains.length : 0,
            lastSyncedAt: (pState && pState.lastSyncedAt) || null
        },
        endpoints: {
            doh,
            dot,
            ipv6Primary: '2a07:a8c0::' + pid.padStart(6, '0').slice(0, 6),
            ipv6Secondary: '2a07:a8c1::' + pid.padStart(6, '0').slice(0, 6),
            setupPageUrl: `https://my.nextdns.io/${pid}/setup`,
            testUrl: 'https://test.nextdns.io'
        },
        guides: [
            {
                id: 'android',
                title: 'Android (Private DNS)',
                steps: [
                    'Buka Pengaturan (Settings) → Jaringan & Internet (Network & Internet) → DNS Pribadi (Private DNS).',
                    'Pilih Nama host penyedia DNS pribadi (Private DNS provider hostname).',
                    `Masukkan: ${dot}`,
                    'Tekan Simpan lalu klik tombol "Cek Status DNS" untuk memastikan sudah aktif.'
                ],
                copyValue: dot
            },
            {
                id: 'windows',
                title: 'Windows 11 / Browser (DNS-over-HTTPS)',
                steps: [
                    'Di Chrome/Edge: Buka Pengaturan → Privasi & Keamanan → Keamanan → Gunakan DNS Aman → Kustom.',
                    `Masukkan URL DoH: ${doh}`,
                    'Atau di Windows 11 Network Properties → Edit DNS → Preferred DNS over HTTPS: On (Manual template) dan isi alamat DoH tersebut.'
                ],
                copyValue: doh
            },
            {
                id: 'ios',
                title: 'iPhone / iPad / macOS',
                steps: [
                    'Unduh aplikasi resmi NextDNS dari App Store, atau pasang profil konfigurasi DNS terenkripsi.',
                    `Aktifkan NextDNS lalu masukkan Profile ID: ${pid} di pengaturan aplikasi.`,
                    'Pastikan VPN/DNS lain tidak bentrok, lalu uji koneksi di bawah.'
                ],
                copyValue: pid
            },
            {
                id: 'mikrotik',
                title: 'Router MikroTik Pelanggan (DoH)',
                steps: [
                    'Buka Winbox → New Terminal pada router MikroTik Anda.',
                    'Impor sertifikat Root CA lalu arahkan Use DoH Server ke URL NextDNS profil Anda.'
                ],
                copyValue: `/tool fetch url="https://curl.se/ca/cacert.pem"\n/certificate import file-name=cacert.pem passphrase=""\n/ip dns set use-doh-server="${doh}" verify-doh-certificate=yes allow-remote-requests=yes`
            }
        ]
    };
}

async function verifyCustomerNextdnsStatus(username, custObj, clientTestResult = null) {
    const pid = String((custObj && custObj.nextdnsProfileId) || '').trim();
    if (!pid) {
        return {
            success: true,
            configured: false,
            verified: false,
            statusCode: 'unassigned',
            message: 'Admin belum menerapkan Profile NextDNS untuk akun customer ini.'
        };
    }

    const clientCheck = clientTestResult && typeof clientTestResult === 'object' ? clientTestResult : null;
    const browserOk = Boolean(clientCheck && String(clientCheck.status || '').toLowerCase() === 'ok');
    const browserClientId = clientCheck && clientCheck.client ? String(clientCheck.client).trim() : '';
    const browserMatchesProfile = browserOk && (!browserClientId || browserClientId.toLowerCase() === pid.toLowerCase());
    const browserProto = clientCheck && clientCheck.protocol ? String(clientCheck.protocol) : '';

    let apiReachable = false;
    let recentLogsCount = 0;
    let queries24h = 0;
    let blocked24h = 0;
    let lastQueryAt = null;
    let activeProtocol = browserProto || '';
    let lastClientIp = (clientCheck && clientCheck.srcIP) ? String(clientCheck.srcIP) : '';
    let apiError = '';

    if (nextdnsConfig.apiKey) {
        try {
            const pidEnc = encodeURIComponent(pid);
            const [logsRes, statusRes] = await Promise.all([
                nextdnsApiRequest(nextdnsConfig.apiKey, `/profiles/${pidEnc}/logs?from=-1h&sort=desc&limit=10`),
                nextdnsApiRequest(nextdnsConfig.apiKey, `/profiles/${pidEnc}/analytics/status?from=-24h`).catch(() => null)
            ]);
            apiReachable = true;
            const list = Array.isArray(logsRes && logsRes.data) ? logsRes.data : [];
            recentLogsCount = list.length;
            if (list.length > 0) {
                lastQueryAt = list[0].timestamp || null;
                if (!activeProtocol && list[0].protocol) activeProtocol = String(list[0].protocol);
                if (!lastClientIp && list[0].clientIp) lastClientIp = String(list[0].clientIp);
            }
            if (statusRes && Array.isArray(statusRes.data)) {
                statusRes.data.forEach(s => {
                    const q = parseInt(s.queries || 0, 10) || 0;
                    queries24h += q;
                    if (s.status === 'blocked') blocked24h += q;
                });
            }
        } catch (err) {
            apiError = err.message || 'Gagal membaca telemetry NextDNS.';
        }
    }

    const lastQueryAgeMin = lastQueryAt ? Math.max(0, Math.round((Date.now() - new Date(lastQueryAt).getTime()) / 60000)) : null;
    const recentTrafficActive = lastQueryAgeMin !== null && lastQueryAgeMin <= 15;
    const verified = browserMatchesProfile || recentTrafficActive;

    let statusCode = 'unverified';
    let message = 'Belum terdeteksi query DNS masuk pada profil NextDNS Anda.';
    if (browserMatchesProfile && recentTrafficActive) {
        statusCode = 'verified_both';
        message = `NextDNS aktif (${activeProtocol || 'Encrypted DNS'}). Perangkat terhubung dan log profil menerima query terbaru.`;
    } else if (browserMatchesProfile) {
        statusCode = 'verified_device';
        message = `Perangkat Anda terhubung ke NextDNS (${activeProtocol || 'Encrypted'}).${!apiReachable ? ' (Cek log server menunggu API key admin.)' : ''}`;
    } else if (browserOk && browserClientId && browserClientId.toLowerCase() !== pid.toLowerCase()) {
        statusCode = 'wrong_profile';
        message = `Perangkat terhubung ke NextDNS, tetapi memakai Profile ID lain (${browserClientId}), bukan ${pid}.`;
    } else if (recentTrafficActive) {
        statusCode = 'verified_profile_logs';
        message = `Profil NextDNS menerima query DNS (${lastQueryAgeMin === 0 ? 'baru saja' : `${lastQueryAgeMin} menit lalu`}) via ${activeProtocol || 'DNS'}.`;
    } else if (apiError) {
        statusCode = 'api_warning';
        message = `Periksa kembali pengaturan DNS perangkat Anda menuju ${pid}.dns.nextdns.io.`;
    }

    return {
        success: true,
        configured: true,
        verified,
        statusCode,
        username,
        profileId: pid,
        profileName: String(custObj.nextdnsProfileName || pid),
        browserCheckStatus: clientCheck ? String(clientCheck.status || 'unknown') : 'not_run',
        browserMatchedProfile: browserMatchesProfile,
        activeProtocol: activeProtocol || '-',
        lastQueryAt,
        lastQueryAgeMinutes: lastQueryAgeMin,
        recentLogsCount1h: recentLogsCount,
        queries24h,
        blocked24h,
        lastClientIp: lastClientIp || '-',
        apiReachable,
        message
    };
}

function nextdnsApiRequest(apiKey, apiPath, optionsOrTimeout = 6000) {
    return new Promise((resolve, reject) => {
        if (!apiKey) return reject(new Error('API Key NextDNS belum diisi.'));
        const opts = (typeof optionsOrTimeout === 'object' && optionsOrTimeout !== null)
            ? optionsOrTimeout
            : { method: 'GET', body: null, timeoutMs: Number(optionsOrTimeout) || 6000 };
        const method = String(opts.method || 'GET').toUpperCase();
        const timeoutMs = Number(opts.timeoutMs) || 8000;
        const payload = opts.body !== undefined && opts.body !== null ? JSON.stringify(opts.body) : null;
        const headers = {
            'X-Api-Key': apiKey,
            'Accept': 'application/json'
        };
        if (payload !== null) {
            headers['Content-Type'] = 'application/json';
            headers['Content-Length'] = Buffer.byteLength(payload, 'utf8');
        }

        const req = https.request({
            hostname: 'api.nextdns.io',
            port: 443,
            path: apiPath,
            method,
            timeout: timeoutMs,
            headers
        }, (resp) => {
            const chunks = [];
            resp.on('data', c => chunks.push(c));
            resp.on('end', () => {
                const raw = Buffer.concat(chunks).toString('utf8');
                if (resp.statusCode === 401 || resp.statusCode === 403) {
                    const err = new Error('API Key NextDNS tidak valid atau tidak memiliki izin.');
                    err.statusCode = resp.statusCode;
                    return reject(err);
                }
                if (resp.statusCode === 404) {
                    const err = new Error('Resource atau Profile ID NextDNS tidak ditemukan.');
                    err.statusCode = 404;
                    return reject(err);
                }
                if (resp.statusCode >= 400) {
                    let msg = `NextDNS API error (HTTP ${resp.statusCode})`;
                    try {
                        const parsed = JSON.parse(raw);
                        if (parsed && parsed.errors && parsed.errors[0] && parsed.errors[0].detail) {
                            msg = parsed.errors[0].detail;
                        }
                    } catch (e) {}
                    const err = new Error(msg);
                    err.statusCode = resp.statusCode;
                    return reject(err);
                }
                if (resp.statusCode === 204 || !raw.trim()) {
                    return resolve({});
                }
                try {
                    resolve(JSON.parse(raw));
                } catch (e) {
                    reject(new Error('Respon NextDNS bukan JSON valid.'));
                }
            });
        });

        req.on('timeout', () => {
            req.destroy();
            reject(new Error(`Koneksi ke api.nextdns.io timeout (${timeoutMs}ms).`));
        });
        req.on('error', (err) => reject(new Error(`Gagal menghubungi api.nextdns.io (${err.code || err.message}).`)));
        if (payload !== null) req.write(payload);
        req.end();
    });
}

function parseAndValidateDomains(rawInput) {
    const items = Array.isArray(rawInput)
        ? rawInput
        : String(rawInput || '').split(/[\s,;]+/);
    const valid = [];
    const invalid = [];
    const seen = new Set();
    for (const raw of items) {
        const cleaned = String(raw || '').trim().toLowerCase().replace(/\.+$/, '');
        if (!cleaned) continue;
        if (!STRICT_DOMAIN_REGEX.test(cleaned)) {
            invalid.push(String(raw || '').trim());
            continue;
        }
        if (!seen.has(cleaned)) {
            seen.add(cleaned);
            valid.push(cleaned);
        }
    }
    return { valid, invalid };
}

function getOrCreateParentalProfileState(profileId) {
    if (!parentalConfig.profiles || typeof parentalConfig.profiles !== 'object') {
        parentalConfig.profiles = {};
    }
    if (!parentalConfig.profiles[profileId]) {
        parentalConfig.profiles[profileId] = {
            blockedApps: [],
            customBlockedDomains: [],
            managedDomains: [],
            lastSyncedAt: null,
            lastSyncStatus: 'idle',
            lastSyncMessage: 'Belum disinkronkan ke NextDNS',
            lastSyncStats: { added: 0, removed: 0, errors: 0, totalActiveDomains: 0 }
        };
    }
    const st = parentalConfig.profiles[profileId];
    if (!Array.isArray(st.blockedApps)) st.blockedApps = [];
    if (!Array.isArray(st.customBlockedDomains)) st.customBlockedDomains = [];
    if (!Array.isArray(st.managedDomains)) st.managedDomains = [];
    return st;
}

function computeDesiredDomainsForProfile(profileState) {
    const blockedSet = new Set(profileState.blockedApps || []);
    const desired = new Set();
    for (const appItem of parentalConfig.apps) {
        if (blockedSet.has(appItem.id) && Array.isArray(appItem.domains)) {
            for (const d of appItem.domains) {
                const dom = String(d || '').trim().toLowerCase();
                if (dom) desired.add(dom);
            }
        }
    }
    for (const cd of (profileState.customBlockedDomains || [])) {
        const dom = String(cd || '').trim().toLowerCase();
        if (dom) desired.add(dom);
    }
    return Array.from(desired);
}

async function runWithConcurrency(tasks, concurrency = 4) {
    const results = [];
    let index = 0;
    const workers = Array.from({ length: Math.min(concurrency, Math.max(1, tasks.length)) }, async () => {
        while (index < tasks.length) {
            const current = index++;
            results[current] = await tasks[current]();
        }
    });
    await Promise.all(workers);
    return results;
}

async function syncParentalControlToNextdns(profileId) {
    const targetPid = String(profileId || nextdnsConfig.profileId || '').trim();
    if (!targetPid || !isValidNextdnsProfileId(targetPid)) {
        throw new Error('Profile ID NextDNS belum valid atau belum dikonfigurasi.');
    }
    if (!nextdnsConfig.apiKey) {
        throw new Error('API Key NextDNS belum diisi di Pengaturan NextDNS.');
    }

    const pState = getOrCreateParentalProfileState(targetPid);
    const desiredList = computeDesiredDomainsForProfile(pState);
    const desiredSet = new Set(desiredList);
    const prevManagedSet = new Set(pState.managedDomains || []);
    const pidEnc = encodeURIComponent(targetPid);

    let remoteDenylistMap = new Map();
    let denylistFetchOk = false;
    try {
        const remoteRes = await nextdnsApiRequest(nextdnsConfig.apiKey, `/profiles/${pidEnc}/denylist`, 9000);
        if (remoteRes && Array.isArray(remoteRes.data)) {
            denylistFetchOk = true;
            for (const entry of remoteRes.data) {
                if (entry && entry.id) {
                    remoteDenylistMap.set(String(entry.id).toLowerCase(), Boolean(entry.active));
                }
            }
        }
    } catch (err) {
        throw new Error(`Gagal membaca denylist NextDNS: ${err.message}`);
    }

    const toRemove = [];
    for (const prevDom of prevManagedSet) {
        if (!desiredSet.has(prevDom)) {
            if (!denylistFetchOk || remoteDenylistMap.has(prevDom)) {
                toRemove.push(prevDom);
            }
        }
    }

    const toEnsure = [];
    for (const dom of desiredList) {
        const currentRemote = remoteDenylistMap.get(dom);
        if (currentRemote === true) continue;
        toEnsure.push({ domain: dom, existsDisabled: currentRemote === false });
    }

    let addedCount = 0;
    let removedCount = 0;
    let errorCount = 0;
    const errorDetails = [];

    await runWithConcurrency(
        toEnsure.map(item => async () => {
            try {
                if (item.existsDisabled) {
                    await nextdnsApiRequest(nextdnsConfig.apiKey, `/profiles/${pidEnc}/denylist/${encodeURIComponent(item.domain)}`, {
                        method: 'PATCH',
                        body: { active: true },
                        timeoutMs: 8000
                    });
                } else {
                    await nextdnsApiRequest(nextdnsConfig.apiKey, `/profiles/${pidEnc}/denylist`, {
                        method: 'POST',
                        body: { id: item.domain, active: true },
                        timeoutMs: 8000
                    });
                }
                addedCount++;
            } catch (err) {
                if (err.statusCode === 409) {
                    try {
                        await nextdnsApiRequest(nextdnsConfig.apiKey, `/profiles/${pidEnc}/denylist/${encodeURIComponent(item.domain)}`, {
                            method: 'PATCH',
                            body: { active: true },
                            timeoutMs: 8000
                        });
                        addedCount++;
                        return;
                    } catch (e2) {}
                }
                errorCount++;
                errorDetails.push(`${item.domain}: ${err.message}`);
            }
        }),
        4
    );

    await runWithConcurrency(
        toRemove.map(dom => async () => {
            try {
                await nextdnsApiRequest(nextdnsConfig.apiKey, `/profiles/${pidEnc}/denylist/${encodeURIComponent(dom)}`, {
                    method: 'DELETE',
                    timeoutMs: 8000
                });
                removedCount++;
            } catch (err) {
                if (err.statusCode === 404) {
                    removedCount++;
                } else {
                    errorCount++;
                    errorDetails.push(`hapus ${dom}: ${err.message}`);
                }
            }
        }),
        4
    );

    // Best-effort sync for NextDNS native Parental Control services (whatsapp, tiktok, instagram, youtube)
    try {
        const svcApps = parentalConfig.apps.filter(a => a.nativeServiceId);
        const blockedSet = new Set(pState.blockedApps || []);
        const remoteSvcRes = await nextdnsApiRequest(nextdnsConfig.apiKey, `/profiles/${pidEnc}/parentalControl/services`, 7000).catch(() => null);
        const remoteSvcMap = new Map();
        if (remoteSvcRes && Array.isArray(remoteSvcRes.data)) {
            for (const s of remoteSvcRes.data) {
                if (s && s.id) remoteSvcMap.set(String(s.id).toLowerCase(), Boolean(s.active));
            }
        }
        for (const appItem of svcApps) {
            const svcId = String(appItem.nativeServiceId).toLowerCase();
            const shouldBlock = blockedSet.has(appItem.id);
            const remoteActive = remoteSvcMap.get(svcId);
            if (shouldBlock && remoteActive !== true) {
                if (remoteActive === false) {
                    await nextdnsApiRequest(nextdnsConfig.apiKey, `/profiles/${pidEnc}/parentalControl/services/${encodeURIComponent(svcId)}`, {
                        method: 'PATCH',
                        body: { active: true },
                        timeoutMs: 7000
                    }).catch(() => {});
                } else {
                    await nextdnsApiRequest(nextdnsConfig.apiKey, `/profiles/${pidEnc}/parentalControl/services`, {
                        method: 'POST',
                        body: { id: svcId, active: true },
                        timeoutMs: 7000
                    }).catch(() => {});
                }
            } else if (!shouldBlock && remoteSvcMap.has(svcId) && remoteActive === true) {
                await nextdnsApiRequest(nextdnsConfig.apiKey, `/profiles/${pidEnc}/parentalControl/services/${encodeURIComponent(svcId)}`, {
                    method: 'DELETE',
                    timeoutMs: 7000
                }).catch(async () => {
                    await nextdnsApiRequest(nextdnsConfig.apiKey, `/profiles/${pidEnc}/parentalControl/services/${encodeURIComponent(svcId)}`, {
                        method: 'PATCH',
                        body: { active: false },
                        timeoutMs: 7000
                    }).catch(() => {});
                });
            }
        }
    } catch (e) {}

    pState.managedDomains = desiredList;
    pState.lastSyncedAt = new Date().toISOString();
    pState.lastSyncStatus = errorCount > 0 ? 'partial' : 'ok';
    pState.lastSyncMessage = errorCount > 0
        ? `Tersinkronisasi dengan ${errorCount} catatan (${errorDetails.slice(0, 2).join('; ')})`
        : `Tersinkronisasi otomatis ke NextDNS (${desiredList.length} domain aktif)`;
    pState.lastSyncStats = {
        added: addedCount,
        removed: removedCount,
        errors: errorCount,
        totalActiveDomains: desiredList.length
    };
    saveParentalConfig();
    return {
        profileId: targetPid,
        state: pState,
        syncStats: pState.lastSyncStats
    };
}

app.post('/api/admin/nextdns/config/get', (req, res) => {
    const session = accounts.tokens[req.body.token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    return res.json({ success: true, config: sanitizeNextdnsConfigForClient(nextdnsConfig, true) });
});

app.post('/api/admin/nextdns/integration-key/regenerate', (req, res) => {
    const session = accounts.tokens[req.body.token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    nextdnsConfig.customerApiKey = 'hs_ndns_' + crypto.randomBytes(16).toString('hex');
    saveNextdnsConfig();
    writeSystemLog('NEXTDNS-CONFIG', 'REGENERATE-CUSTOMER-API-KEY', { operator: session.username });
    return res.json({
        success: true,
        message: 'API Key integrasi website customer berhasil diperbarui.',
        customerApiKey: nextdnsConfig.customerApiKey
    });
});

let nextdnsProfilesCache = { apiKeyHash: '', fetchedAt: 0, profiles: [] };

async function fetchAllNextdnsProfiles(apiKey, useCache = false) {
    const cleanKey = String(apiKey || '').trim();
    if (!cleanKey) return [];
    const keyHash = crypto.createHash('sha256').update(cleanKey).digest('hex');
    if (useCache && nextdnsProfilesCache.apiKeyHash === keyHash && (Date.now() - nextdnsProfilesCache.fetchedAt) < 20000) {
        return nextdnsProfilesCache.profiles;
    }

    const collected = [];
    const seenIds = new Set();
    let cursor = '';
    const seenCursors = new Set();

    for (let page = 0; page < 20; page++) {
        const qs = new URLSearchParams({ limit: '100' });
        if (cursor) qs.set('cursor', cursor);
        const result = await nextdnsApiRequest(cleanKey, `/profiles?${qs.toString()}`, 8000);
        const items = Array.isArray(result && result.data) ? result.data : [];
        for (const p of items) {
            const id = String((p && p.id) || '').trim();
            if (!id || seenIds.has(id)) continue;
            seenIds.add(id);
            collected.push({
                id,
                name: String((p && p.name) || id || 'Profil')
            });
        }
        const nextCur = result && result.meta && result.meta.pagination && result.meta.pagination.cursor
            ? String(result.meta.pagination.cursor).trim()
            : '';
        if (!nextCur || seenCursors.has(nextCur) || items.length === 0) break;
        seenCursors.add(nextCur);
        cursor = nextCur;
    }

    nextdnsProfilesCache = { apiKeyHash: keyHash, fetchedAt: Date.now(), profiles: collected };
    return collected;
}

app.post('/api/admin/nextdns/profiles', async (req, res) => {
    const { token, apiKey } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });

    const keyToUse = String(apiKey || '').trim() || nextdnsConfig.apiKey;
    if (!keyToUse) {
        return res.status(400).json({ success: false, message: 'Masukkan API Key NextDNS terlebih dahulu.' });
    }
    try {
        const list = await fetchAllNextdnsProfiles(keyToUse, false);
        return res.json({ success: true, profiles: list });
    } catch (err) {
        return res.status(400).json({ success: false, message: err.message || 'Gagal mengambil daftar profil NextDNS.' });
    }
});

app.post('/api/admin/nextdns/config/save', async (req, res) => {
    const { token, enabled, apiKey, profileId } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });

    const nextEnabled = enabled !== false;
    const cleanProfileId = String(profileId || '').trim();
    const nextKey = String(apiKey || '').trim() || nextdnsConfig.apiKey;

    if (!nextEnabled) {
        nextdnsConfig.enabled = false;
        saveNextdnsConfig();
        writeSystemLog('NEXTDNS-CONFIG', 'DISABLE-CONFIG', { operator: session.username });
        return res.json({
            success: true,
            message: 'Integrasi NextDNS dinonaktifkan.',
            config: sanitizeNextdnsConfigForClient(nextdnsConfig, true)
        });
    }

    if (!nextKey) {
        return res.status(400).json({ success: false, message: 'API Key NextDNS wajib diisi.' });
    }
    if (!cleanProfileId || !isValidNextdnsProfileId(cleanProfileId)) {
        return res.status(400).json({ success: false, message: 'Profile ID NextDNS tidak valid (contoh: abc123).' });
    }

    let profileName = cleanProfileId;
    try {
        const profileData = await nextdnsApiRequest(nextKey, `/profiles/${encodeURIComponent(cleanProfileId)}`);
        if (profileData && profileData.data && profileData.data.name) {
            profileName = String(profileData.data.name);
        }
    } catch (err) {
        return res.status(400).json({ success: false, message: err.message || 'Gagal memverifikasi akun NextDNS.' });
    }

    nextdnsConfig = {
        ...nextdnsConfig,
        enabled: true,
        apiKey: nextKey,
        profileId: cleanProfileId,
        profileName
    };
    saveNextdnsConfig();
    writeSystemLog('NEXTDNS-CONFIG', 'UPDATE-CONFIG', {
        operator: session.username,
        profileId: nextdnsConfig.profileId,
        profileName: nextdnsConfig.profileName
    });

    return res.json({
        success: true,
        message: `Terhubung ke profil NextDNS "${profileName}" (${cleanProfileId})!`,
        config: sanitizeNextdnsConfigForClient(nextdnsConfig, true)
    });
});

app.post('/api/admin/nextdns/logs', async (req, res) => {
    const { token, status, search, device, from, limit, cursor, profileId: reqProfileId } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });

    const cfgSafe = sanitizeNextdnsConfigForClient(nextdnsConfig, true);
    const customerProfiles = getAssignedCustomerNextdnsList();
    const overridePid = String(reqProfileId || '').trim();
    const targetPid = (overridePid && isValidNextdnsProfileId(overridePid)) ? overridePid : nextdnsConfig.profileId;

    if (!nextdnsConfig.apiKey || !targetPid || (!overridePid && !nextdnsConfig.enabled)) {
        return res.json({
            success: true,
            configured: false,
            config: cfgSafe,
            customerProfiles,
            activeProfileId: '',
            logs: [],
            summary: null,
            nextCursor: null
        });
    }

    const allowedFrom = new Set(['-1h', '-6h', '-24h', '-7d', '-30d', '-60d', '-90d', '-1M', '-2M', '-3M']);
    const cleanFrom = allowedFrom.has(String(from || '')) ? String(from) : '-6h';
    const allowedStatus = new Set(['blocked', 'allowed', 'default', 'error']);
    const cleanStatus = allowedStatus.has(String(status || '')) ? String(status) : '';
    const cleanLimit = Math.max(10, Math.min(100, parseInt(limit, 10) || 50));
    const cleanSearch = String(search || '').trim().slice(0, 120);
    const cleanDevice = String(device || '').trim().slice(0, 64);
    const cleanCursor = String(cursor || '').trim();

    const params = new URLSearchParams();
    params.set('from', cleanFrom);
    params.set('sort', 'desc');
    params.set('limit', String(cleanLimit));
    if (cleanStatus) params.set('status', cleanStatus);
    if (cleanSearch) params.set('search', cleanSearch);
    if (cleanDevice) params.set('device', cleanDevice);
    if (cleanCursor) params.set('cursor', cleanCursor);

    const pidEnc = encodeURIComponent(targetPid);
    try {
        const requests = [
            nextdnsApiRequest(nextdnsConfig.apiKey, `/profiles/${pidEnc}/logs?${params.toString()}`, 9000)
        ];
        if (!cleanCursor) {
            requests.push(
                nextdnsApiRequest(nextdnsConfig.apiKey, `/profiles/${pidEnc}/analytics/status?from=${encodeURIComponent(cleanFrom)}`, 9000)
                    .catch(() => null)
            );
        }

        const [logsRes, statusRes, allProfilesRes] = await Promise.all([
            ...requests,
            fetchAllNextdnsProfiles(nextdnsConfig.apiKey, Boolean(cleanCursor)).catch(() => [])
        ]);
        const allProfiles = Array.isArray(allProfilesRes) ? allProfilesRes : [];
        const rawLogs = Array.isArray(logsRes && logsRes.data) ? logsRes.data : [];
        const logs = rawLogs.map(item => ({
            timestamp: item.timestamp || '',
            domain: String(item.domain || ''),
            root: String(item.root || ''),
            status: String(item.status || 'default'),
            protocol: String(item.protocol || ''),
            encrypted: Boolean(item.encrypted),
            clientIp: String(item.clientIp || ''),
            client: String(item.client || ''),
            device: item.device && typeof item.device === 'object'
                ? {
                    id: String(item.device.id || ''),
                    name: String(item.device.name || ''),
                    model: String(item.device.model || '')
                }
                : null,
            reasons: Array.isArray(item.reasons)
                ? item.reasons.map(r => String(r.name || r.id || '')).filter(Boolean)
                : []
        }));

        let summary = null;
        if (statusRes && Array.isArray(statusRes.data)) {
            let total = 0;
            let blocked = 0;
            let allowed = 0;
            let normal = 0;
            statusRes.data.forEach(s => {
                const q = parseInt(s.queries || 0, 10) || 0;
                total += q;
                if (s.status === 'blocked') blocked += q;
                else if (s.status === 'allowed') allowed += q;
                else normal += q;
            });
            summary = { total, blocked, allowed, normal };
        }

        const nextCursor = logsRes && logsRes.meta && logsRes.meta.pagination && logsRes.meta.pagination.cursor
            ? String(logsRes.meta.pagination.cursor)
            : null;

        const matchedCust = customerProfiles.find(cp => cp.profileId === targetPid);
        const matchedAccountProfile = allProfiles.find(p => p.id === targetPid);
        return res.json({
            success: true,
            configured: true,
            config: cfgSafe,
            customerProfiles,
            allProfiles,
            activeProfileId: targetPid,
            activeProfileName: matchedCust
                ? `${matchedCust.username} · ${matchedCust.profileName}`
                : (matchedAccountProfile ? matchedAccountProfile.name : (cfgSafe.profileName || targetPid)),
            logs,
            summary,
            nextCursor,
            fetchedAt: new Date().toISOString()
        });
    } catch (err) {
        return res.status(502).json({
            success: false,
            configured: true,
            config: cfgSafe,
            customerProfiles,
            activeProfileId: targetPid,
            message: err.message || 'Gagal mengambil log aktivitas dari NextDNS.'
        });
    }
});

// Customer NextDNS Profile & DNS Verification (In-App + External Website Integration)
app.post('/api/customer/nextdns/profile', (req, res) => {
    const { token, username: reqUsername } = req.body;
    const session = accounts.tokens[token];
    if (!session) return res.status(403).json({ success: false, message: 'Sesi login tidak valid.' });

    const targetUser = (session.role === 'admin' && reqUsername) ? String(reqUsername).trim() : session.username;
    const cust = accounts.customers[targetUser];
    if (!cust) {
        return res.status(404).json({ success: false, message: 'Data customer tidak ditemukan.' });
    }
    return res.json({ success: true, ...buildCustomerNextdnsGuidePayload(targetUser, cust) });
});

app.get('/api/customer/nextdns/profile', (req, res) => {
    const auth = authorizeNextdnsIntegration(req);
    if (!auth.authorized) return res.status(403).json({ success: false, message: 'Token atau API Key tidak valid.' });
    const targetUser = (auth.role === 'customer') ? auth.username : String(req.query.username || '').trim();
    if (!targetUser || !accounts.customers[targetUser]) {
        return res.status(404).json({ success: false, message: 'Data customer tidak ditemukan.' });
    }
    return res.json({ success: true, ...buildCustomerNextdnsGuidePayload(targetUser, accounts.customers[targetUser]) });
});

app.post('/api/customer/nextdns/verify', async (req, res) => {
    const { token, username: reqUsername, clientTestResult } = req.body;
    const session = accounts.tokens[token];
    if (!session) return res.status(403).json({ success: false, message: 'Sesi login tidak valid.' });

    const targetUser = (session.role === 'admin' && reqUsername) ? String(reqUsername).trim() : session.username;
    const cust = accounts.customers[targetUser];
    if (!cust) {
        return res.status(404).json({ success: false, message: 'Data customer tidak ditemukan.' });
    }
    const result = await verifyCustomerNextdnsStatus(targetUser, cust, clientTestResult);
    return res.json(result);
});

app.get('/api/integration/customer-nextdns', (req, res) => {
    const auth = authorizeNextdnsIntegration(req);
    if (!auth.authorized) {
        return res.status(403).json({ success: false, message: 'Sertakan header X-Api-Key atau Authorization Bearer token yang valid.' });
    }
    const targetUser = (auth.role === 'customer') ? auth.username : String(req.query.username || '').trim();
    if (!targetUser) {
        return res.status(400).json({ success: false, message: 'Parameter ?username= wajib diisi.' });
    }
    const cust = accounts.customers[targetUser];
    if (!cust) {
        return res.status(404).json({ success: false, message: `Customer "${targetUser}" tidak ditemukan.` });
    }
    return res.json({
        success: true,
        ...buildCustomerNextdnsGuidePayload(targetUser, cust)
    });
});

app.post('/api/integration/customer-nextdns/verify', async (req, res) => {
    const auth = authorizeNextdnsIntegration(req);
    if (!auth.authorized) {
        return res.status(403).json({ success: false, message: 'Sertakan header X-Api-Key atau Authorization Bearer token yang valid.' });
    }
    const targetUser = (auth.role === 'customer') ? auth.username : String((req.body && req.body.username) || (req.query && req.query.username) || '').trim();
    if (!targetUser) {
        return res.status(400).json({ success: false, message: 'Field username wajib diisi.' });
    }
    const cust = accounts.customers[targetUser];
    if (!cust) {
        return res.status(404).json({ success: false, message: `Customer "${targetUser}" tidak ditemukan.` });
    }
    const result = await verifyCustomerNextdnsStatus(targetUser, cust, req.body && req.body.clientTestResult);
    return res.json(result);
});

app.get('/api/integration/nextdns/profiles', async (req, res) => {
    const auth = authorizeNextdnsIntegration(req);
    if (!auth.authorized || auth.role === 'customer') {
        return res.status(403).json({ success: false, message: 'Memerlukan X-Api-Key integrasi atau token Admin.' });
    }
    if (!nextdnsConfig.apiKey) {
        return res.status(400).json({ success: false, message: 'API Key NextDNS belum dikonfigurasi oleh Admin.' });
    }
    try {
        const profiles = await fetchAllNextdnsProfiles(nextdnsConfig.apiKey, false);
        return res.json({ success: true, profiles, assignedCustomers: getAssignedCustomerNextdnsList() });
    } catch (err) {
        return res.status(502).json({ success: false, message: err.message || 'Gagal membaca daftar profil NextDNS.' });
    }
});

// ================= NEXTDNS PARENTAL CONTROL (DEBIAN PERSISTED + AUTO SYNC) =================
app.post('/api/admin/nextdns/parental/get', (req, res) => {
    const session = accounts.tokens[req.body.token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });

    const reqPid = String((req.body && req.body.profileId) || '').trim();
    const targetPid = (reqPid && isValidNextdnsProfileId(reqPid)) ? reqPid : String(nextdnsConfig.profileId || '').trim();
    const pState = targetPid ? getOrCreateParentalProfileState(targetPid) : {
        blockedApps: [],
        customBlockedDomains: [],
        managedDomains: [],
        lastSyncedAt: null,
        lastSyncStatus: 'idle',
        lastSyncMessage: 'Pilih atau hubungkan Profile ID NextDNS terlebih dahulu.',
        lastSyncStats: { added: 0, removed: 0, errors: 0, totalActiveDomains: 0 }
    };

    return res.json({
        success: true,
        profileId: targetPid,
        hasNextdnsCredentials: Boolean(nextdnsConfig.apiKey && targetPid),
        storagePath: 'data/nextdns_parental.json',
        apps: parentalConfig.apps,
        blockedApps: pState.blockedApps,
        customBlockedDomains: pState.customBlockedDomains,
        desiredDomainsCount: targetPid ? computeDesiredDomainsForProfile(pState).length : 0,
        syncInfo: {
            lastSyncedAt: pState.lastSyncedAt,
            lastSyncStatus: pState.lastSyncStatus,
            lastSyncMessage: pState.lastSyncMessage,
            lastSyncStats: pState.lastSyncStats
        }
    });
});

app.post('/api/admin/nextdns/parental/toggle-app', async (req, res) => {
    const { token, profileId, appId, blocked } = req.body || {};
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });

    const cleanAppId = String(appId || '').trim();
    const appDef = parentalConfig.apps.find(a => a.id === cleanAppId);
    if (!appDef) return res.status(400).json({ success: false, message: 'Aplikasi tidak ditemukan dalam daftar Debian.' });

    const reqPid = String(profileId || '').trim();
    const targetPid = (reqPid && isValidNextdnsProfileId(reqPid)) ? reqPid : String(nextdnsConfig.profileId || '').trim();
    if (!targetPid || !isValidNextdnsProfileId(targetPid)) {
        return res.status(400).json({ success: false, message: 'Profile ID NextDNS belum valid atau belum dihubungkan.' });
    }

    const pState = getOrCreateParentalProfileState(targetPid);
    const shouldBlock = Boolean(blocked);
    const set = new Set(pState.blockedApps);
    if (shouldBlock) set.add(cleanAppId);
    else set.delete(cleanAppId);
    pState.blockedApps = Array.from(set);
    saveParentalConfig();

    if (!nextdnsConfig.apiKey) {
        return res.status(400).json({
            success: false,
            savedLocally: true,
            message: `${appDef.name} disimpan ke Debian, tetapi API Key NextDNS belum diisi untuk sinkronisasi otomatis.`,
            blockedApps: pState.blockedApps
        });
    }

    try {
        const syncRes = await syncParentalControlToNextdns(targetPid);
        writeSystemLog('NEXTDNS-PARENTAL', shouldBlock ? 'BLOCK-APP' : 'ALLOW-APP', {
            operator: session.username,
            profileId: targetPid,
            appId: cleanAppId,
            appName: appDef.name,
            stats: syncRes.syncStats
        });
        return res.json({
            success: true,
            message: shouldBlock
                ? `${appDef.name} diblokir & otomatis disinkronkan ke NextDNS (${appDef.domains.length} domain).`
                : `${appDef.name} diizinkan kembali & otomatis dihapus dari blokir NextDNS.`,
            profileId: targetPid,
            blockedApps: pState.blockedApps,
            customBlockedDomains: pState.customBlockedDomains,
            desiredDomainsCount: computeDesiredDomainsForProfile(pState).length,
            syncInfo: {
                lastSyncedAt: pState.lastSyncedAt,
                lastSyncStatus: pState.lastSyncStatus,
                lastSyncMessage: pState.lastSyncMessage,
                lastSyncStats: pState.lastSyncStats
            }
        });
    } catch (err) {
        return res.status(502).json({
            success: false,
            savedLocally: true,
            message: `Tersimpan di Debian, namun gagal sinkron ke NextDNS: ${err.message}`,
            blockedApps: pState.blockedApps
        });
    }
});

app.post('/api/admin/nextdns/parental/update-domains', async (req, res) => {
    const { token, appId, domains, resetDefault, profileId } = req.body || {};
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });

    const cleanAppId = String(appId || '').trim();
    const appDef = parentalConfig.apps.find(a => a.id === cleanAppId);
    if (!appDef) return res.status(400).json({ success: false, message: 'Aplikasi tidak ditemukan.' });

    if (resetDefault) {
        const defaultDef = DEFAULT_PARENTAL_APPS.find(a => a.id === cleanAppId);
        if (defaultDef) appDef.domains = [...defaultDef.domains];
    } else {
        const { valid, invalid } = parseAndValidateDomains(domains);
        if (invalid.length > 0) {
            return res.status(400).json({
                success: false,
                message: `Format domain tidak valid: ${invalid.slice(0, 3).join(', ')} (masukkan nama domain saja, misal tiktok.com).`
            });
        }
        if (valid.length === 0) {
            return res.status(400).json({ success: false, message: 'Minimal harus ada 1 domain valid untuk aplikasi ini.' });
        }
        appDef.domains = valid;
    }

    saveParentalConfig();

    const affectedProfiles = Object.entries(parentalConfig.profiles || {})
        .filter(([, st]) => Array.isArray(st.blockedApps) && st.blockedApps.includes(cleanAppId))
        .map(([pid]) => pid);
    const reqPid = String(profileId || '').trim();
    if (reqPid && isValidNextdnsProfileId(reqPid)) {
        const reqState = getOrCreateParentalProfileState(reqPid);
        if (reqState.blockedApps.includes(cleanAppId) && !affectedProfiles.includes(reqPid)) {
            affectedProfiles.push(reqPid);
        }
    }

    let resynced = 0;
    const resyncErrors = [];
    if (nextdnsConfig.apiKey && affectedProfiles.length > 0) {
        for (const pid of affectedProfiles) {
            try {
                await syncParentalControlToNextdns(pid);
                resynced++;
            } catch (e) {
                resyncErrors.push(`${pid}: ${e.message}`);
            }
        }
    }

    writeSystemLog('NEXTDNS-PARENTAL', 'UPDATE-APP-DOMAINS', {
        operator: session.username,
        appId: cleanAppId,
        domainCount: appDef.domains.length,
        resyncedProfiles: resynced
    });

    return res.json({
        success: true,
        message: resynced > 0
            ? `${appDef.domains.length} domain ${appDef.name} disimpan di Debian & otomatis diperbarui di ${resynced} profil NextDNS.`
            : `${appDef.domains.length} domain ${appDef.name} disimpan di Debian.`,
        app: appDef,
        resyncErrors
    });
});

app.post('/api/admin/nextdns/parental/sync', async (req, res) => {
    const { token, profileId, customBlockedDomains } = req.body || {};
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });

    const reqPid = String(profileId || '').trim();
    const targetPid = (reqPid && isValidNextdnsProfileId(reqPid)) ? reqPid : String(nextdnsConfig.profileId || '').trim();
    if (!targetPid || !isValidNextdnsProfileId(targetPid)) {
        return res.status(400).json({ success: false, message: 'Profile ID NextDNS belum valid atau belum dikonfigurasi.' });
    }

    const pState = getOrCreateParentalProfileState(targetPid);
    if (customBlockedDomains !== undefined) {
        const { valid, invalid } = parseAndValidateDomains(customBlockedDomains);
        if (invalid.length > 0) {
            return res.status(400).json({
                success: false,
                message: `Domain tambahan tidak valid: ${invalid.slice(0, 3).join(', ')}`
            });
        }
        pState.customBlockedDomains = valid;
        saveParentalConfig();
    }

    if (!nextdnsConfig.apiKey) {
        return res.status(400).json({ success: false, message: 'API Key NextDNS belum diisi di Pengaturan NextDNS.' });
    }

    try {
        const syncRes = await syncParentalControlToNextdns(targetPid);
        writeSystemLog('NEXTDNS-PARENTAL', 'SYNC-PROFILE', {
            operator: session.username,
            profileId: targetPid,
            stats: syncRes.syncStats
        });
        return res.json({
            success: true,
            message: syncRes.state.lastSyncMessage,
            profileId: targetPid,
            blockedApps: pState.blockedApps,
            customBlockedDomains: pState.customBlockedDomains,
            desiredDomainsCount: computeDesiredDomainsForProfile(pState).length,
            syncInfo: {
                lastSyncedAt: pState.lastSyncedAt,
                lastSyncStatus: pState.lastSyncStatus,
                lastSyncMessage: pState.lastSyncMessage,
                lastSyncStats: pState.lastSyncStats
            }
        });
    } catch (err) {
        return res.status(502).json({ success: false, message: err.message || 'Gagal sinkronisasi ke NextDNS.' });
    }
});

// ================= FINANCE PORTAL =================
app.post('/api/payment/history', (req, res) => { const session = accounts.tokens[req.body.token]; if(!session) return res.status(403).json({success:false}); let filtered = (session.role === 'admin') ? payments : payments.filter(p => p.username === session.username); res.json({ success: true, data: [...filtered].reverse() }); });
app.post('/api/customer/submit-payment', (req, res) => { 
    const session = accounts.tokens[req.body.token]; if(!session) return res.status(403).json({success:false}); 
    const payloadBayar = { id: crypto.randomBytes(8).toString('hex'), username: session.username, nominal: parseInt(req.body.nominal) || 0, catatan: req.body.catatan || '', buktiBase64: req.body.imageBase64, status: 'pending', durasiDisetujui: null, createdAt: dapatkanWaktuWIB().toISOString() };
    payments.push(payloadBayar); savePayments(); 
    writeSystemLog("FINANCE-PAYMENT", "CUSTOMER-SUBMIT-BUKTI-BAYAR", { id: payloadBayar.id, username: payloadBayar.username, nominal: payloadBayar.nominal });
    res.json({ success: true, message: 'Sukses mengirim bukti transfer!' }); 
});
app.post('/api/admin/action-payment', async (req, res) => {
    const { token, paymentId, action, tipeDurasi, jumlahDurasi, modePerpanjangan, expiredDateBaru } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });

    const idx = payments.findIndex(p => p.id === paymentId);
    if (idx === -1) return res.json({ success: false, message: 'Transaksi pembayaran tidak ditemukan.' });
    const trx = payments[idx];

    if (action === 'reject') {
        trx.status = 'rejected';
        savePayments();
        writeSystemLog("FINANCE-PAYMENT", "ADMIN-REJECT-PEMBAYARAN", { target_id: paymentId, customer: trx.username });
        return res.json({ success: true, message: `Pembayaran ${trx.username} ditolak.` });
    }

    if (action === 'approve') {
        const cTarget = trx.username;
        const targetCust = accounts.customers[cTarget];
        if (!targetCust) {
            return res.json({ success: false, message: `Akun customer "${cTarget}" belum ada di daftar Pelanggan Web. Buat atau periksa akun customer terlebih dahulu.` });
        }

        let newExpiredObj = null;
        let labelDurasi = '';

        if (modePerpanjangan === 'tanggal' || (!jumlahDurasi && expiredDateBaru)) {
            if (!expiredDateBaru) {
                return res.json({ success: false, message: 'Pilih tanggal masa aktif baru terlebih dahulu!' });
            }
            if (expiredDateBaru === 'Unlimited') {
                targetCust.expiredDate = 'Unlimited';
                labelDurasi = 'Unlimited';
            } else {
                newExpiredObj = parseExpiredDate(expiredDateBaru);
                if (!newExpiredObj) {
                    return res.json({ success: false, message: 'Format tanggal masa aktif baru tidak valid!' });
                }
                targetCust.expiredDate = newExpiredObj.toISOString();
                labelDurasi = `Sampai ${newExpiredObj.toLocaleDateString('id-ID', { timeZone: 'Asia/Jakarta', day: '2-digit', month: 'short', year: 'numeric' })}`;
            }
        } else {
            const angka = parseInt(jumlahDurasi, 10);
            if (isNaN(angka) || angka <= 0) {
                return res.json({ success: false, message: 'Masukkan jumlah durasi perpanjangan yang valid (> 0)!' });
            }
            const sekarang = new Date();
            const existingExp = parseExpiredDate(targetCust.expiredDate);
            const tglAcuan = (existingExp && existingExp.getTime() > sekarang.getTime()) ? new Date(existingExp.getTime()) : new Date(sekarang.getTime());

            if (tipeDurasi === 'bulan') {
                tglAcuan.setMonth(tglAcuan.getMonth() + angka);
            } else if (tipeDurasi === 'tahun') {
                tglAcuan.setFullYear(tglAcuan.getFullYear() + angka);
            } else if (tipeDurasi === 'jam') {
                tglAcuan.setTime(tglAcuan.getTime() + angka * 60 * 60 * 1000);
            } else {
                tglAcuan.setTime(tglAcuan.getTime() + angka * 24 * 60 * 60 * 1000);
            }

            newExpiredObj = tglAcuan;
            targetCust.expiredDate = newExpiredObj.toISOString();
            labelDurasi = `${angka} ${tipeDurasi || 'hari'}`;
        }

        saveAccounts();
        trx.status = 'approved';
        trx.durasiDisetujui = labelDurasi;
        savePayments();

        const arsipVoucher = permissions.filter(v => v.createdBy === cTarget);
        for (let vch of arsipVoucher) {
            executionQueue.push({ action: 'enable', name: vch.name });
            let pIdx = permissions.findIndex(p => p.name === vch.name);
            if (pIdx !== -1) permissions[pIdx].statusLock = 'active';
        }
        savePermissions();

        writeSystemLog("FINANCE-PAYMENT", "ADMIN-APPROVE-PEMBAYARAN", { target_id: paymentId, customer: cTarget, tambahan_waktu: trx.durasiDisetujui, expired_baru: targetCust.expiredDate });
        return res.json({
            success: true,
            message: `Pembayaran ${cTarget} disetujui! Masa aktif diperbarui.`,
            newExpiredDate: targetCust.expiredDate,
            durasiDisetujui: trx.durasiDisetujui
        });
    }

    return res.json({ success: false, message: 'Aksi tidak dikenal.' });
});
app.post('/api/payment/delete', (req, res) => {
    const { token, paymentId } = req.body; const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    const targetTrx = payments.find(p => p.id === paymentId); if (!targetTrx) return res.json({ success: false, message: 'Data tidak ditemukan.' });
    payments = payments.filter(p => p.id !== paymentId); savePayments();
    writeSystemLog("FINANCE-PAYMENT", "ADMIN-DELETE-PEMBUKUAN-TRX", { id_transaksi: paymentId, username_customer: targetTrx.username, nominal_dihapus: targetTrx.nominal, status_terakhir: targetTrx.status });
    res.json({ success: true, message: 'Riwayat data pembukuan transaksi berhasil dibersihkan!' });
});

// ================= MANAJEMEN AKUN CUSTOMER WEB =================
app.post('/api/admin/create-user', async (req, res) => { 
    const { token, username, password, email, allowedUsers, expiredDate, oldUsername, allowedProfiles, maxUserLimit, hargaPerBulan, waktuTungguNilai, waktuTungguSatuan, nextdnsProfileId, nextdnsProfileName } = req.body; 
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    const cleanUser = String(username || '').trim();
    const cleanPass = String(password || '').trim();
    if (!cleanUser || !cleanPass) return res.json({ success: false, message: 'Username dan password customer wajib diisi!' });

    const existingCust = (oldUsername && accounts.customers[oldUsername]) || accounts.customers[cleanUser] || {};
    if (oldUsername && oldUsername !== cleanUser) delete accounts.customers[oldUsername]; 
    let finalExpired = "Unlimited";
    if (expiredDate && String(expiredDate).trim() && expiredDate !== "Unlimited") {
        const parsedExp = parseExpiredDate(expiredDate);
        finalExpired = parsedExp ? parsedExp.toISOString() : "Unlimited";
    }
    
    let processedRules = [];
    if (allowedUsers) {
        if (Array.isArray(allowedUsers)) { processedRules = allowedUsers.map(s => String(s).trim()).filter(Boolean); } 
        else { processedRules = String(allowedUsers).split(',').map(s => String(s).trim()).filter(s => s.length > 0); }
    }

    let finalNextdnsId = existingCust.nextdnsProfileId || '';
    let finalNextdnsName = existingCust.nextdnsProfileName || '';
    if (nextdnsProfileId !== undefined) {
        const cleanNdnsId = String(nextdnsProfileId || '').trim();
        if (!cleanNdnsId) {
            finalNextdnsId = '';
            finalNextdnsName = '';
        } else {
            if (!isValidNextdnsProfileId(cleanNdnsId)) {
                return res.json({ success: false, message: 'Format Profile ID NextDNS tidak valid (hanya huruf, angka, - atau _, 3–32 karakter).' });
            }
            finalNextdnsId = cleanNdnsId;
            finalNextdnsName = String(nextdnsProfileName || '').trim() || cleanNdnsId;
            if (nextdnsConfig.apiKey && (!nextdnsProfileName || nextdnsProfileName === cleanNdnsId)) {
                try {
                    const pInfo = await nextdnsApiRequest(nextdnsConfig.apiKey, `/profiles/${encodeURIComponent(cleanNdnsId)}`, 3000);
                    if (pInfo && pInfo.data && pInfo.data.name) finalNextdnsName = String(pInfo.data.name);
                } catch (e) {}
            }
        }
    }

    accounts.customers[cleanUser] = {
        password: cleanPass,
        email: email || "",
        allowedUsers: processedRules,
        expiredDate: finalExpired,
        allowedProfiles: allowedProfiles ? String(allowedProfiles).split(',').map(s=>s.trim()).filter(Boolean) : ['default'],
        maxUserLimit: maxUserLimit ? parseInt(maxUserLimit) : 5,
        hargaPerBulan: hargaPerBulan ? parseInt(hargaPerBulan) : 0,
        waktuTungguNilai: waktuTungguNilai || "60",
        waktuTungguSatuan: waktuTungguSatuan || "menit",
        nextdnsProfileId: finalNextdnsId,
        nextdnsProfileName: finalNextdnsName
    }; 
    saveAccounts(); 
    
    writeSystemLog("ADMIN-MANAGE-CUSTOMER", "CUSTOMER-SAVED-OR-UPDATED", {
        customer_username: cleanUser,
        max_limit: maxUserLimit,
        penanda: processedRules,
        expiredDate: finalExpired,
        nextdnsProfileId: finalNextdnsId || '-'
    });
    res.json({ success: true, message: `Data customer "${cleanUser}" berhasil disimpan.` }); 
});

app.post('/api/admin/delete-user', (req, res) => {
    const { token, username } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    if (!username || !accounts.customers[username]) {
        return res.json({ success: false, message: 'Gagal! Data customer tidak ditemukan di database.' });
    }
    const dataCustomerLama = accounts.customers[username];

    const voucherMilikCustomer = permissions.filter(p => p.createdBy === username);
    const voucherPendingMilikCustomer = pendingVouchers.filter(pv => pv.createdBy === username);

    voucherMilikCustomer.forEach(vch => {
        executionQueue.push({ action: 'kick_then_delete', name: vch.name, reason: 'CUSTOMER-ACCOUNT-DELETED', owner: username });
    });
    voucherPendingMilikCustomer.forEach(vch => {
        executionQueue.push({ action: 'delete_only', name: vch.name, reason: 'CUSTOMER-ACCOUNT-DELETED', owner: username });
    });

    delete accounts.customers[username];
    saveAccounts();

    passkeys = passkeys.filter(pk => !(pk.role === 'customer' && pk.username === username));
    savePasskeys();

    permissions = permissions.filter(p => p.createdBy !== username);
    pendingVouchers = pendingVouchers.filter(pv => pv.createdBy !== username);
    savePermissions();
    savePendingVouchers();

    writeSystemLog("ADMIN-MANAGE-CUSTOMER", "CUSTOMER-DELETED-CASCADE-MIKROTIK", {
        customer_yang_dihapus: username,
        email: dataCustomerLama.email || '-',
        jumlah_voucher_ikut_dibersihkan: voucherMilikCustomer.length + voucherPendingMilikCustomer.length,
        daftar_nama_voucher: [
            ...voucherMilikCustomer.map(v => v.name),
            ...voucherPendingMilikCustomer.map(vp => vp.name)
        ]
    });

    res.json({ 
        success: true, 
        message: `Sukses menghapus customer "${username}"! Seluruh ${voucherMilikCustomer.length} gawai/voucher miliknya telah dimasukkan ke antrean hapus massal MikroTik.` 
    });
});

// ================= ENDPOINT KICK DINAMIS =================
app.post('/api/admin/kick-single-device', (req, res) => { 
    const { token, key } = req.body; 
    const session = accounts.tokens[token];
    if (!session) return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    const targetDevice = db.devices[key]; 
    if (targetDevice && targetDevice.username) { 
        executionQueue.push({ action: 'kick', name: targetDevice.username, reason: 'MANUAL-WEB' }); 
        return res.json({ success: true, message: "Masuk antrean kick!" }); 
    } 
    res.json({ success: false, message: "Perangkat tidak ditemukan." }); 
});

app.post('/api/data/monitor/disconnect', (req, res) => {
    const { username, key } = req.body;
    let targetUsername = username;

    if (key && db.devices[key]) {
        targetUsername = db.devices[key].username;
    }

    if (targetUsername) {
        executionQueue.push({ action: 'kick', name: targetUsername, reason: 'TELEGRAM-BOT-TRIGGER' });
        return res.json({ 
            success: true, 
            message: `User ${targetUsername} berhasil masuk antrean kick!` 
        });
    }

    return res.status(400).json({ success: false, message: "Gagal! Username tidak valid." });
});

app.post('/api/admin/get-users', (req, res) => {
    const session = accounts.tokens[req.body.token];
    if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    res.json(accounts.customers);
});
app.post('/api/admin/get-mac-history', (req, res) => { const { token } = req.body; if (!token || !accounts.tokens[token] || accounts.tokens[token].role !== 'admin') return res.status(403).json({ success: false }); res.json({ success: true, history: Object.values(macHistory) }); });
app.post('/api/admin/delete-single-device', (req, res) => {
    const { token, key } = req.body;
    const session = accounts.tokens[token];
    if (!session) return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    delete db.devices[key]; queueSaveDb(); res.json({ success: true, message: "Card dibersihkan!" });
});
app.post('/api/auth/status', (req, res) => { const session = accounts.tokens[req.body.token]; if (!session) return res.status(401).json({ role: 'guest' }); if (session.role === 'admin') return res.json({ role: 'admin', username: 'admin' }); const uData = accounts.customers[session.username]; if (!uData) return res.status(401).json({ role: 'guest' }); const isExpired = cekApakahCustomerExpired(session.username); return res.json({ role: 'customer', username: session.username, ...uData, status: isExpired ? 'expired' : 'active' }); });

app.post('/api/auth/update-password', (req, res) => {
    const { token, oldPassword, newPassword } = req.body;
    const session = accounts.tokens[token];
    if (!session) return res.status(403).json({ success: false, message: 'Sesi kedaluwarsa!' });
    if (!newPassword || String(newPassword).trim().length < 2) return res.status(400).json({ success: false, message: 'Password baru minimal 2 karakter.' });

    if (session.role === 'admin') {
        if (accounts.adminAuth.password !== oldPassword) return res.status(403).json({ success: false, message: 'Password lama Admin salah!' });
        accounts.adminAuth.password = newPassword;
    } else {
        const uData = accounts.customers[session.username];
        if (!uData || uData.password !== oldPassword) return res.status(403).json({ success: false, message: 'Password lama Anda salah!' });
        uData.password = newPassword;
    }
    saveAccounts();
    writeSystemLog("SECURITY-AUTH", "PASSWORD-CHANGED-SUCCESS", { role: session.role, account: session.username });
    res.json({ success: true, message: 'Password panel web berhasil diperbarui!' });
});

app.post('/api/auth/login', (req, res) => { 
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '').trim();
    if (!username || !password) return res.status(400).json({ success: false, message: 'Username dan password wajib diisi.' });
    const secureToken = crypto.randomBytes(32).toString('hex'); 
    const tokenKeys = Object.keys(accounts.tokens);
    if (tokenKeys.length > 100) {
        tokenKeys.slice(0, tokenKeys.length - 100).forEach(k => delete accounts.tokens[k]);
    }
    if (username === 'admin' && password === accounts.adminAuth.password) {
        accounts.tokens[secureToken] = { role: 'admin', username: 'admin' };
        saveAccounts();
        return res.json({ success: true, role: 'admin', token: secureToken });
    } 
    if (accounts.customers[username] && accounts.customers[username].password === password) {
        accounts.tokens[secureToken] = { role: 'customer', username };
        saveAccounts();
        return res.json({ success: true, role: 'customer', token: secureToken });
    } 
    res.status(401).json({ success: false, message: 'Username atau password salah!' }); 
});

// ================= PASSKEY (WEBAUTHN / FIDO2) AUTHENTICATION =================
const passkeyChallenges = new Map();

function cleanupExpiredPasskeyChallenges() {
    const now = Date.now();
    for (const [k, v] of passkeyChallenges.entries()) {
        if (!v || v.expiresAt <= now) passkeyChallenges.delete(k);
    }
    if (passkeyChallenges.size > 250) {
        const overflow = passkeyChallenges.size - 250;
        let i = 0;
        for (const k of passkeyChallenges.keys()) {
            passkeyChallenges.delete(k);
            if (++i >= overflow) break;
        }
    }
}

function resolveWebAuthnContext(req) {
    const rawOrigin = String(req.headers.origin || '').trim();
    if (!rawOrigin) {
        return { ok: false, message: 'Header Origin browser tidak ditemukan. Buka melalui browser HTTPS atau localhost.' };
    }
    let parsed;
    try {
        parsed = new URL(rawOrigin);
    } catch (e) {
        return { ok: false, message: 'Format Origin tidak valid.' };
    }
    const hostname = parsed.hostname.toLowerCase();
    const isLocalHost = hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]';
    const isSecureProto = parsed.protocol === 'https:' || (parsed.protocol === 'http:' && isLocalHost);
    if (!isSecureProto) {
        return { ok: false, message: 'Passkey hanya berfungsi pada koneksi HTTPS atau localhost.' };
    }
    const fwdHost = String(req.headers['x-forwarded-host'] || req.headers.host || '')
        .split(',')[0]
        .trim()
        .replace(/:\d+$/, '')
        .toLowerCase();
    if (fwdHost && fwdHost !== hostname) {
        return { ok: false, message: 'Origin dan Host domain tidak cocok untuk verifikasi Passkey.' };
    }
    return { ok: true, origin: parsed.origin, rpID: hostname };
}

function formatPasskeyPublicSummary(pk) {
    return {
        id: pk.id,
        label: pk.label || 'Passkey Perangkat',
        rpId: pk.rpId || '-',
        deviceType: pk.deviceType || 'singleDevice',
        backedUp: Boolean(pk.backedUp),
        createdAt: pk.createdAt || null,
        lastUsedAt: pk.lastUsedAt || null
    };
}

app.post('/api/auth/passkey/list', (req, res) => {
    const session = accounts.tokens[req.body.token];
    if (!session) return res.status(403).json({ success: false, message: 'Sesi tidak valid!' });
    const owned = passkeys
        .filter(pk => pk.role === session.role && pk.username === session.username)
        .map(formatPasskeyPublicSummary);
    res.json({ success: true, passkeys: owned });
});

app.post('/api/auth/passkey/register/options', async (req, res) => {
    const session = accounts.tokens[req.body.token];
    if (!session) return res.status(403).json({ success: false, message: 'Sesi tidak valid!' });
    const ctx = resolveWebAuthnContext(req);
    if (!ctx.ok) return res.status(400).json({ success: false, message: ctx.message });

    try {
        cleanupExpiredPasskeyChallenges();
        const label = String(req.body.label || '').replace(/[\r\n\0]/g, ' ').trim().slice(0, 40) || 'Passkey Perangkat';
        const existingForRp = passkeys.filter(
            pk => pk.role === session.role && pk.username === session.username && pk.rpId === ctx.rpID
        );
        const userIdBytes = new Uint8Array(
            crypto.createHash('sha256').update(`${session.role}:${session.username}`).digest()
        );
        const options = await generateRegistrationOptions({
            rpName: 'Administrator HS',
            rpID: ctx.rpID,
            userName: session.username,
            userDisplayName: session.role === 'admin' ? 'Administrator (HS)' : session.username,
            userID: userIdBytes,
            attestationType: 'none',
            excludeCredentials: existingForRp.map(pk => ({
                id: pk.id,
                transports: Array.isArray(pk.transports) ? pk.transports : []
            })),
            authenticatorSelection: {
                residentKey: 'required',
                userVerification: 'preferred'
            },
            timeout: 60000
        });

        const challengeId = crypto.randomBytes(24).toString('hex');
        passkeyChallenges.set(challengeId, {
            challenge: options.challenge,
            type: 'register',
            role: session.role,
            username: session.username,
            rpID: ctx.rpID,
            origin: ctx.origin,
            label,
            expiresAt: Date.now() + 120000
        });
        res.json({ success: true, challengeId, options });
    } catch (e) {
        res.status(500).json({ success: false, message: `Gagal menyiapkan registrasi Passkey: ${e.message}` });
    }
});

app.post('/api/auth/passkey/register/verify', async (req, res) => {
    const { token, challengeId, response } = req.body;
    const session = accounts.tokens[token];
    if (!session) return res.status(403).json({ success: false, message: 'Sesi tidak valid!' });

    const ctx = resolveWebAuthnContext(req);
    if (!ctx.ok) return res.status(400).json({ success: false, message: ctx.message });

    cleanupExpiredPasskeyChallenges();
    const ch = passkeyChallenges.get(String(challengeId || ''));
    passkeyChallenges.delete(String(challengeId || ''));
    if (!ch || ch.type !== 'register' || ch.expiresAt <= Date.now()) {
        return res.status(400).json({ success: false, message: 'Sesi tantangan Passkey kedaluwarsa. Silakan ulangi.' });
    }
    if (ch.role !== session.role || ch.username !== session.username) {
        return res.status(403).json({ success: false, message: 'Kepemilikan sesi registrasi Passkey tidak cocok!' });
    }
    if (ctx.origin !== ch.origin || ctx.rpID !== ch.rpID) {
        return res.status(400).json({ success: false, message: 'Domain Origin berubah selama proses registrasi.' });
    }
    if (!response || typeof response !== 'object') {
        return res.status(400).json({ success: false, message: 'Data respons Passkey tidak valid.' });
    }

    try {
        const verification = await verifyRegistrationResponse({
            response,
            expectedChallenge: ch.challenge,
            expectedOrigin: ch.origin,
            expectedRPID: ch.rpID,
            requireUserVerification: false
        });
        if (!verification.verified || !verification.registrationInfo || !verification.registrationInfo.credential) {
            return res.status(400).json({ success: false, message: 'Verifikasi kriptografi Passkey gagal.' });
        }

        const cred = verification.registrationInfo.credential;
        if (passkeys.some(pk => pk.id === cred.id)) {
            return res.status(400).json({ success: false, message: 'Passkey perangkat ini sudah terdaftar sebelumnya.' });
        }

        const record = {
            id: cred.id,
            publicKey: Buffer.from(cred.publicKey).toString('base64url'),
            counter: Number(cred.counter) || 0,
            transports: Array.isArray(cred.transports)
                ? cred.transports
                : (Array.isArray(response?.response?.transports) ? response.response.transports : []),
            deviceType: verification.registrationInfo.credentialDeviceType || 'singleDevice',
            backedUp: Boolean(verification.registrationInfo.credentialBackedUp),
            rpId: ch.rpID,
            username: session.username,
            role: session.role,
            label: ch.label || 'Passkey Perangkat',
            createdAt: new Date().toISOString(),
            lastUsedAt: null
        };
        passkeys.push(record);
        savePasskeys();
        writeSystemLog('SECURITY-AUTH', 'PASSKEY-REGISTERED', { role: session.role, account: session.username, rpId: ch.rpID, label: record.label });
        res.json({
            success: true,
            message: `Passkey "${record.label}" berhasil didaftarkan!`,
            passkey: formatPasskeyPublicSummary(record)
        });
    } catch (e) {
        res.status(400).json({ success: false, message: `Gagal memverifikasi Passkey: ${e.message}` });
    }
});

app.post('/api/auth/passkey/delete', (req, res) => {
    const { token, id } = req.body;
    const session = accounts.tokens[token];
    if (!session) return res.status(403).json({ success: false, message: 'Sesi tidak valid!' });
    const cleanId = String(id || '').trim();
    if (!cleanId) return res.status(400).json({ success: false, message: 'ID Passkey tidak valid.' });

    const beforeLen = passkeys.length;
    passkeys = passkeys.filter(pk => !(pk.id === cleanId && pk.role === session.role && pk.username === session.username));
    if (passkeys.length === beforeLen) {
        return res.status(404).json({ success: false, message: 'Passkey tidak ditemukan atau bukan milik akun ini.' });
    }
    savePasskeys();
    writeSystemLog('SECURITY-AUTH', 'PASSKEY-DELETED', { role: session.role, account: session.username });
    res.json({
        success: true,
        message: 'Passkey berhasil dihapus dari akun Anda.',
        passkeys: passkeys.filter(pk => pk.role === session.role && pk.username === session.username).map(formatPasskeyPublicSummary)
    });
});

app.post('/api/auth/passkey/login/options', async (req, res) => {
    const ctx = resolveWebAuthnContext(req);
    if (!ctx.ok) return res.status(400).json({ success: false, message: ctx.message });

    try {
        cleanupExpiredPasskeyChallenges();
        const cleanUsername = String(req.body.username || '').trim();
        let matching = passkeys.filter(pk => pk.rpId === ctx.rpID);
        if (cleanUsername) {
            matching = matching.filter(pk => pk.username === cleanUsername);
        }
        if (matching.length === 0) {
            return res.status(404).json({
                success: false,
                code: 'NO_PASSKEYS',
                message: cleanUsername
                    ? `Akun "${cleanUsername}" belum memiliki Passkey pada domain ini. Login dengan password terlebih dahulu lalu daftarkan Passkey di Pengaturan.`
                    : 'Belum ada Passkey terdaftar pada domain ini. Masuk pakai password sekali lalu daftarkan Passkey di menu Pengaturan.'
            });
        }

        const options = await generateAuthenticationOptions({
            rpID: ctx.rpID,
            allowCredentials: cleanUsername
                ? matching.map(pk => ({ id: pk.id, transports: Array.isArray(pk.transports) ? pk.transports : [] }))
                : undefined,
            userVerification: 'preferred',
            timeout: 60000
        });

        const challengeId = crypto.randomBytes(24).toString('hex');
        passkeyChallenges.set(challengeId, {
            challenge: options.challenge,
            type: 'auth',
            rpID: ctx.rpID,
            origin: ctx.origin,
            expectedUsername: cleanUsername || null,
            expiresAt: Date.now() + 120000
        });
        res.json({ success: true, challengeId, options });
    } catch (e) {
        res.status(500).json({ success: false, message: `Gagal memulai login Passkey: ${e.message}` });
    }
});

app.post('/api/auth/passkey/login/verify', async (req, res) => {
    const { challengeId, response } = req.body;
    const ctx = resolveWebAuthnContext(req);
    if (!ctx.ok) return res.status(400).json({ success: false, message: ctx.message });

    cleanupExpiredPasskeyChallenges();
    const ch = passkeyChallenges.get(String(challengeId || ''));
    passkeyChallenges.delete(String(challengeId || ''));
    if (!ch || ch.type !== 'auth' || ch.expiresAt <= Date.now()) {
        return res.status(400).json({ success: false, message: 'Tantangan login Passkey kedaluwarsa. Coba lagi.' });
    }
    if (ctx.origin !== ch.origin || ctx.rpID !== ch.rpID) {
        return res.status(400).json({ success: false, message: 'Domain Origin tidak konsisten.' });
    }
    if (!response || typeof response !== 'object' || !response.id) {
        return res.status(400).json({ success: false, message: 'Respons Passkey tidak valid.' });
    }

    const saved = passkeys.find(pk => pk.id === response.id && pk.rpId === ch.rpID);
    if (!saved) {
        return res.status(401).json({ success: false, message: 'Passkey tidak dikenali di server atau sudah dicabut.' });
    }
    if (ch.expectedUsername && saved.username !== ch.expectedUsername) {
        return res.status(401).json({ success: false, message: 'Passkey tidak cocok dengan username yang dipilih.' });
    }
    if (saved.role !== 'admin' && !accounts.customers[saved.username]) {
        return res.status(401).json({ success: false, message: 'Akun pemilik Passkey sudah tidak tersedia.' });
    }

    try {
        const verification = await verifyAuthenticationResponse({
            response,
            expectedChallenge: ch.challenge,
            expectedOrigin: ch.origin,
            expectedRPID: ch.rpID,
            credential: {
                id: saved.id,
                publicKey: new Uint8Array(Buffer.from(saved.publicKey, 'base64url')),
                counter: Number(saved.counter) || 0,
                transports: Array.isArray(saved.transports) ? saved.transports : []
            },
            requireUserVerification: false
        });
        if (!verification.verified) {
            return res.status(401).json({ success: false, message: 'Verifikasi tanda tangan Passkey gagal.' });
        }

        if (verification.authenticationInfo) {
            saved.counter = Number(verification.authenticationInfo.newCounter) || saved.counter;
            saved.backedUp = Boolean(verification.authenticationInfo.credentialBackedUp);
        }
        saved.lastUsedAt = new Date().toISOString();
        savePasskeys();

        const secureToken = crypto.randomBytes(32).toString('hex');
        const tokenKeys = Object.keys(accounts.tokens);
        if (tokenKeys.length > 100) {
            tokenKeys.slice(0, tokenKeys.length - 100).forEach(k => delete accounts.tokens[k]);
        }
        accounts.tokens[secureToken] = { role: saved.role, username: saved.username };
        saveAccounts();
        writeSystemLog('SECURITY-AUTH', 'PASSKEY-LOGIN-SUCCESS', { role: saved.role, account: saved.username, label: saved.label, rpId: ch.rpID });

        res.json({ success: true, role: saved.role, username: saved.username, token: secureToken });
    } catch (e) {
        res.status(401).json({ success: false, message: `Autentikasi Passkey gagal: ${e.message}` });
    }
});

// ================= WEB LOG STREAM LITE =================
app.post('/api/log/read-stream', (req, res) => {
    try {
        const session = accounts.tokens[req.body.token];
        if (!session || session.role !== 'admin') return res.status(403).json({ success: false, message: 'Akses ditolak!' });
        if (!fs.existsSync(SYSTEM_LOG_FILE)) return res.json({ success: true, logs: "Belum ada log." });

        const stat = fs.statSync(SYSTEM_LOG_FILE); const fileSize = stat.size;
        const maxBytesToRead = 50 * 1024; const bytesToRead = Math.min(fileSize, maxBytesToRead);
        const startPosition = fileSize - bytesToRead;

        const buffer = Buffer.alloc(bytesToRead); const fileDescriptor = fs.openSync(SYSTEM_LOG_FILE, 'r');
        fs.readSync(fileDescriptor, buffer, 0, bytesToRead, startPosition); fs.closeSync(fileDescriptor);

        let logPotongan = buffer.toString('utf8');
        if (startPosition > 0) {
            const indexBarisPertama = logPotongan.indexOf('\n');
            if (indexBarisPertama !== -1) logPotongan = "[... Log Lama Dipotong ...]\n" + logPotongan.substring(indexBarisPertama + 1);
        }
        res.json({ success: true, logs: logPotongan });
    } catch (e) { res.json({ success: false, message: e.message }); }
});

// ================= REMOTE TERMINAL DEBIAN 13 & SSH CEPAT (ADMIN ONLY, WEBSOCKET PTY) =================
const terminalTickets = new Map();
const activeTerminalSessions = new Set();
const MAX_TERMINAL_SESSIONS = 5;

function cleanupExpiredTerminalTickets() {
    const now = Date.now();
    for (const [k, v] of terminalTickets.entries()) {
        if (!v || v.expiresAt <= now) terminalTickets.delete(k);
    }
}

function validateSshTargetInput(rawTarget) {
    if (!rawTarget || typeof rawTarget !== 'object') return null;
    const username = String(rawTarget.username || '').trim();
    const host = String(rawTarget.host || '').trim();
    const portNum = rawTarget.port !== undefined && rawTarget.port !== '' ? parseInt(rawTarget.port, 10) : 22;
    const label = String(rawTarget.label || '').replace(/[\r\n\0]/g, ' ').trim().slice(0, 40);

    if (!/^[a-zA-Z0-9._-]{1,32}$/.test(username)) {
        return { error: 'Username SSH tidak valid (gunakan huruf, angka, titik, underscore, atau strip).' };
    }
    if (!/^[a-zA-Z0-9][a-zA-Z0-9.:-]{0,127}$/.test(host)) {
        return { error: 'Host atau IP SSH tidak valid.' };
    }
    if (!Number.isFinite(portNum) || portNum < 1 || portNum > 65535) {
        return { error: 'Port SSH harus di antara 1 sampai 65535.' };
    }
    return { username, host, port: portNum, label };
}

function getTerminalRuntimeTarget(sshConfig = null) {
    const inContainer = fs.existsSync('/.dockerenv');
    const isRoot = typeof process.getuid === 'function' ? process.getuid() === 0 : false;
    const pid1Ok = isHostPid1Accessible();

    const pythonBins = ['/usr/bin/python3', '/usr/local/bin/python3'];
    const pythonPath = pythonBins.find(p => {
        try { return fs.existsSync(p); } catch (e) { return false; }
    }) || null;

    if (sshConfig) {
        const sshArgs = [
            'ssh',
            '-tt',
            '-o', 'StrictHostKeyChecking=accept-new',
            '-p', String(sshConfig.port || 22),
            '--',
            `${sshConfig.username}@${sshConfig.host}`
        ];
        const useHostNs = inContainer && isRoot && pid1Ok && (fs.existsSync('/host/fs/usr/bin/ssh') || fs.existsSync('/host/fs/bin/ssh'));
        return {
            mode: 'ssh-remote',
            hostLabel: `SSH: ${sshConfig.username}@${sshConfig.host}:${sshConfig.port || 22}`,
            pythonPath,
            targetCmd: useHostNs ? ['nsenter', '-t', '1', '-m', '-u', '-n', '-i', ...sshArgs] : sshArgs
        };
    }

    if (inContainer && isRoot && pid1Ok) {
        const hostShell = fs.existsSync('/host/fs/bin/bash') ? '/bin/bash' : '/bin/sh';
        const shellArgs = hostShell === '/bin/bash' ? ['-il'] : ['-i'];
        return {
            mode: 'debian-host-nsenter',
            hostLabel: 'Debian 13 Host (Root Shell via nsenter)',
            pythonPath,
            targetCmd: ['nsenter', '-t', '1', '-m', '-u', '-n', '-i', hostShell, ...shellArgs]
        };
    }

    const localShell = fs.existsSync('/bin/bash') ? '/bin/bash' : '/bin/sh';
    const localArgs = localShell === '/bin/bash' ? ['-il'] : ['-i'];
    return {
        mode: inContainer ? 'container-shell' : 'local-shell',
        hostLabel: inContainer
            ? 'Shell Kontainer (Aktifkan pid: host & privileged untuk masuk Host Debian 13)'
            : `${os.hostname()} (${os.platform()} ${os.arch()})`,
        pythonPath,
        targetCmd: [localShell, ...localArgs]
    };
}

app.post('/api/system/ssh-profiles/list', (req, res) => {
    const { token } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    }
    res.json({ success: true, profiles: sshProfiles });
});

app.post('/api/system/ssh-profiles/save', (req, res) => {
    const { token, id, label, username, host, port } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    }
    const validated = validateSshTargetInput({ label, username, host, port });
    if (!validated || validated.error) {
        return res.status(400).json({ success: false, message: (validated && validated.error) || 'Data SSH tidak valid.' });
    }

    const existingIdx = id ? sshProfiles.findIndex(p => p.id === id) : -1;
    const entry = {
        id: (existingIdx !== -1 ? id : crypto.randomBytes(6).toString('hex')),
        label: validated.label || `${validated.username}@${validated.host}`,
        username: validated.username,
        host: validated.host,
        port: validated.port
    };

    if (existingIdx !== -1) {
        sshProfiles[existingIdx] = entry;
    } else {
        sshProfiles.push(entry);
    }
    saveSshProfiles();
    writeSystemLog('SYSTEM-SSH', 'SSH-PROFILE-SAVE', { operator: session.username, target: `${entry.username}@${entry.host}:${entry.port}` });
    res.json({ success: true, profile: entry, profiles: sshProfiles, message: `Profil SSH ${entry.username}@${entry.host} disimpan.` });
});

app.post('/api/system/ssh-profiles/delete', (req, res) => {
    const { token, id } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Akses ditolak!' });
    }
    const cleanId = String(id || '').trim();
    const beforeLen = sshProfiles.length;
    sshProfiles = sshProfiles.filter(p => p.id !== cleanId);
    if (sshProfiles.length === beforeLen) {
        return res.status(404).json({ success: false, message: 'Profil SSH tidak ditemukan.' });
    }
    saveSshProfiles();
    writeSystemLog('SYSTEM-SSH', 'SSH-PROFILE-DELETE', { operator: session.username, id: cleanId });
    res.json({ success: true, profiles: sshProfiles, message: 'Profil SSH berhasil dihapus.' });
});

app.post('/api/system/terminal/ticket', (req, res) => {
    const { token, sshProfileId, sshTarget } = req.body;
    const session = accounts.tokens[token];
    if (!session || session.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Akses ditolak! Hanya Admin yang diizinkan membuka terminal server.' });
    }
    cleanupExpiredTerminalTickets();
    if (activeTerminalSessions.size >= MAX_TERMINAL_SESSIONS) {
        return res.status(429).json({ success: false, message: `Maksimum ${MAX_TERMINAL_SESSIONS} sesi terminal aktif tercapai.` });
    }

    let sshConfig = null;
    if (sshProfileId) {
        const found = sshProfiles.find(p => p.id === String(sshProfileId).trim());
        if (!found) {
            return res.status(404).json({ success: false, message: 'Profil SSH tidak ditemukan.' });
        }
        sshConfig = { username: found.username, host: found.host, port: found.port || 22, label: found.label };
    } else if (sshTarget) {
        const validated = validateSshTargetInput(sshTarget);
        if (!validated || validated.error) {
            return res.status(400).json({ success: false, message: (validated && validated.error) || 'Target SSH tidak valid.' });
        }
        sshConfig = validated;
    }

    const ticket = crypto.randomBytes(32).toString('hex');
    terminalTickets.set(ticket, {
        username: session.username,
        expiresAt: Date.now() + 30000,
        sshConfig
    });
    const target = getTerminalRuntimeTarget(sshConfig);
    res.json({
        success: true,
        ticket,
        mode: target.mode,
        hostLabel: target.hostLabel
    });
});

const server = http.createServer(app);
const terminalWss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });

function isAllowedWsOrigin(req) {
    const origin = req.headers.origin;
    if (!origin) return true;
    try {
        const originUrl = new URL(origin);
        const forwardedHost = (req.headers['x-forwarded-host'] || '').split(',')[0].trim();
        const hostHeader = (forwardedHost || req.headers.host || '').trim();
        if (!hostHeader) return false;
        return originUrl.host === hostHeader;
    } catch (e) {
        return false;
    }
}

server.on('upgrade', (req, socket, head) => {
    try {
        const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
        if (parsedUrl.pathname !== '/ws/terminal') {
            socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
            socket.destroy();
            return;
        }
        if (!isAllowedWsOrigin(req)) {
            socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
            socket.destroy();
            return;
        }
        cleanupExpiredTerminalTickets();
        const ticket = String(parsedUrl.searchParams.get('ticket') || '').trim();
        const ticketInfo = terminalTickets.get(ticket);
        terminalTickets.delete(ticket);

        if (!ticketInfo || ticketInfo.expiresAt <= Date.now()) {
            socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
            socket.destroy();
            return;
        }
        if (activeTerminalSessions.size >= MAX_TERMINAL_SESSIONS) {
            socket.write('HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n');
            socket.destroy();
            return;
        }

        terminalWss.handleUpgrade(req, socket, head, (ws) => {
            terminalWss.emit('connection', ws, req, ticketInfo, parsedUrl);
        });
    } catch (e) {
        socket.destroy();
    }
});

terminalWss.on('connection', (ws, req, ticketInfo, parsedUrl) => {
    const initCols = Math.max(20, Math.min(300, parseInt(parsedUrl.searchParams.get('cols'), 10) || 100));
    const initRows = Math.max(5, Math.min(120, parseInt(parsedUrl.searchParams.get('rows'), 10) || 28));
    const target = getTerminalRuntimeTarget(ticketInfo.sshConfig || null);
    const ptyBridgePath = path.join(__dirname, 'pty_bridge.py');
    const usePythonPty = Boolean(target.pythonPath && fs.existsSync(ptyBridgePath));

    let proc = null;
    const childEnv = {
        ...process.env,
        TERM: 'xterm-256color',
        COLORTERM: 'truecolor',
        HOME: process.env.HOME || '/root',
        LANG: process.env.LANG || 'C.UTF-8',
        TERM_COLS: String(initCols),
        TERM_ROWS: String(initRows)
    };

    if (usePythonPty) {
        proc = spawn(target.pythonPath, [ptyBridgePath, ...target.targetCmd], {
            env: childEnv,
            stdio: ['pipe', 'pipe', 'pipe', 'pipe']
        });
    } else {
        const quotedCmd = target.targetCmd.map(a => `'${String(a).replace(/'/g, "'\\''")}'`).join(' ');
        proc = spawn('script', ['-qefc', quotedCmd, '/dev/null'], {
            env: childEnv,
            stdio: ['pipe', 'pipe', 'pipe']
        });
    }

    const sessionEntry = { ws, proc, username: ticketInfo.username };
    activeTerminalSessions.add(sessionEntry);
    writeSystemLog('SYSTEM-TERMINAL', ticketInfo.sshConfig ? 'TERMINAL-SSH-START' : 'TERMINAL-SESSION-START', {
        operator: ticketInfo.username,
        mode: target.mode,
        target: ticketInfo.sshConfig ? `${ticketInfo.sshConfig.username}@${ticketInfo.sshConfig.host}:${ticketInfo.sshConfig.port}` : 'host',
        ptyEngine: usePythonPty ? 'python-pty' : 'util-linux-script'
    });

    const safeSend = (obj) => {
        if (ws.readyState === 1) {
            try { ws.send(JSON.stringify(obj)); } catch (e) {}
        }
    };

    safeSend({
        type: 'meta',
        mode: target.mode,
        hostLabel: target.hostLabel,
        ptyEngine: usePythonPty ? 'python-pty' : 'script-fallback'
    });

    let closed = false;
    let idleTimer = null;
    const resetIdleTimer = () => {
        if (idleTimer) clearTimeout(idleTimer);
        idleTimer = setTimeout(() => {
            safeSend({ type: 'output', data: '\r\n\x1b[33m[Sesi terminal ditutup otomatis karena tidak ada aktivitas selama 30 menit]\x1b[0m\r\n' });
            teardown();
        }, 30 * 60 * 1000);
    };

    const teardown = () => {
        if (closed) return;
        closed = true;
        if (idleTimer) clearTimeout(idleTimer);
        activeTerminalSessions.delete(sessionEntry);
        if (proc && !proc.killed) {
            try { proc.kill('SIGTERM'); } catch (e) {}
            setTimeout(() => {
                try { if (proc && !proc.killed) proc.kill('SIGKILL'); } catch (e) {}
            }, 500);
        }
        try {
            if (ws.readyState === 1 || ws.readyState === 0) ws.close();
        } catch (e) {}
        writeSystemLog('SYSTEM-TERMINAL', 'TERMINAL-SESSION-END', { operator: ticketInfo.username });
    };

    resetIdleTimer();

    if (proc.stdout) {
        proc.stdout.on('data', (chunk) => {
            resetIdleTimer();
            safeSend({ type: 'output', data: chunk.toString('utf8') });
        });
    }
    if (proc.stderr) {
        proc.stderr.on('data', (chunk) => {
            resetIdleTimer();
            safeSend({ type: 'output', data: chunk.toString('utf8') });
        });
    }

    proc.on('exit', (code) => {
        safeSend({ type: 'exit', code: typeof code === 'number' ? code : 0 });
        teardown();
    });
    proc.on('error', (err) => {
        safeSend({ type: 'output', data: `\r\n\x1b[31m[Gagal menjalankan shell: ${err.message}]\x1b[0m\r\n` });
        teardown();
    });

    ws.on('message', (rawMsg) => {
        resetIdleTimer();
        let msg = null;
        try {
            msg = JSON.parse(rawMsg.toString('utf8'));
        } catch (e) {
            return;
        }
        if (!msg || typeof msg !== 'object') return;
        if (msg.type === 'input' && typeof msg.data === 'string') {
            if (msg.data.length > 8192) return;
            if (proc && proc.stdin && proc.stdin.writable) {
                try { proc.stdin.write(msg.data); } catch (e) {}
            }
        } else if (msg.type === 'resize') {
            const cols = Math.max(20, Math.min(300, parseInt(msg.cols, 10) || 100));
            const rows = Math.max(5, Math.min(120, parseInt(msg.rows, 10) || 28));
            if (usePythonPty && proc && proc.stdio && proc.stdio[3] && proc.stdio[3].writable) {
                try { proc.stdio[3].write(`${cols},${rows}\n`); } catch (e) {}
            }
        }
    });

    ws.on('close', teardown);
    ws.on('error', teardown);
});

server.listen(PORT, '0.0.0.0', () => console.log(`Administrator HS Engine running on port ${PORT}`));