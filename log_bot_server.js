const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = 3009; 

app.use(cors());
app.use(express.json({ limit: '100mb' }));

// ================= KONFIGURASI UTAMA TELEGRAM BOT & TOPIC ID =================
const TELEGRAM_TOKEN = '8320607521:AAEKu1Yi-DYD3HpPCfazHO-dtVj4P2iao-M'; 
const CHAT_ID = '-1001645153058'; 

const TOPICS = {
    "SYSTEM": 62954,       // Untuk Cron Job, Trigger System, Boot Info, Error Internal
    "VOUCHER": 62956,      // Untuk Tambah/Edit/Hapus Voucher & Tambah/Edit Customer
    "PAYMENT": 62958,      // Untuk Upload Bukti Bayar Customer & ACC/Reject Pembayaran Admin
    "TELEMETRY": 62960     // LOG TELEMETRY MIKROTIK (LOGIN/LOGOUT GAWAI) AKTIF KEMBALI 100%
};

const DATA_DIR = path.join(__dirname, 'data');
const SYSTEM_LOG_FILE = path.join(DATA_DIR, 'api_debug.log');

function kirimKeTelegram(topicKey, textMessage) {
    const threadId = TOPICS[topicKey.toUpperCase()];
    const payload = {
        chat_id: CHAT_ID,
        text: textMessage,
        parse_mode: 'Markdown'
    };
    if (threadId) {
        payload.message_thread_id = threadId;
    }

    fetch(`https://api.telegram.org/bot${TELEGRAM_TOKEN}/sendMessage`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
    })
    .catch(err => {
        console.error(`[BOT ERROR] Gagal kirim ke topik ${topicKey}:`, err.message);
    });
}

// ================= ENDPOINT RECEIVER LOG =================
app.post('/api/log/trigger', (req, res) => {
    const { category, actionType, detail } = req.body;
    if (!category || !actionType) return res.status(400).json({ success: false });

    let targetTopic = "SYSTEM"; 
    let emoji = "⚙️";
    
    const catUpper = category.toUpperCase();
    const actUpper = actionType.toUpperCase();

    // 1. KLASIFIKASI TOPIK TELEMETRY (MikroTik Login & Logout Gawai)
    if (catUpper.includes("MIKROTIK") || actUpper.includes("LOGIN") || actUpper.includes("LOGOUT") || catUpper.includes("TELEMETRY")) {
        targetTopic = "TELEMETRY";
        emoji = "📡";
    } 
    // 2. KLASIFIKASI TOPIK VOUCHER (Manajemen Voucher & Customer)
    else if (catUpper.includes("VOUCHER") || catUpper.includes("QUEUE") || catUpper.includes("USERMANAGER") || actUpper.includes("CUSTOMER")) {
        targetTopic = "VOUCHER"; 
        emoji = "🎫";
    } 
    // 3. KLASIFIKASI TOPIK PAYMENT (Upload Bukti & Verifikasi Pembayaran)
    else if (catUpper.includes("PAYMENT") || catUpper.includes("ACTION-PAYMENT") || actUpper.includes("PAY")) {
        targetTopic = "PAYMENT"; 
        emoji = "💰";
    }

    const waktuWIB = new Date().toLocaleString("id-ID", { timeZone: "Asia/Jakarta" });
    let detailText = typeof detail === 'object' ? JSON.stringify(detail, null, 2) : String(detail);

    // Kirim Detail Log ke Grup Telegram tanpa ada yang diabaikan
    const pesanTelegram = `*${emoji} [${actionType.toUpperCase()}]*\n` +
                          `*Waktu:* \`${waktuWIB} WIB\`\n` +
                          `*Kategori:* \`${category}\`\n\n` +
                          `*📦 PAYLOAD DATA:*\n\`\`\`json\n${detailText}\n\`\`\``;

    kirimKeTelegram(targetTopic, pesanTelegram);
    res.json({ success: true });
});

// ================= ENDPOINT WEB LOG STREAM LITE =================
app.post('/api/log/read-stream', (req, res) => {
    try {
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

app.listen(PORT, '0.0.0.0', () => console.log(`Log Engine active on internal container port ${PORT}`));