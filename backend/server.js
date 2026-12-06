const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'arai2026';
const TOKEN_SECRET =
    process.env.TOKEN_SECRET ||
    crypto.createHash('sha256').update(`${ADMIN_PASSWORD}:dr-arai-kazbek-session`).digest('hex');

const BOOKINGS_FILE = path.join(__dirname, 'bookings.json');
const ROOT_DIR = path.join(__dirname, '..');

app.use(cors());
app.use(express.json({ limit: '64kb' }));

app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', uptime: Math.round(process.uptime()) });
});

function readBookings() {
    if (!fs.existsSync(BOOKINGS_FILE)) return [];
    try {
        const raw = JSON.parse(fs.readFileSync(BOOKINGS_FILE, 'utf8'));
        return Array.isArray(raw) ? raw : [];
    } catch (_) {
        return [];
    }
}

function writeBookings(list) {
    fs.writeFileSync(BOOKINGS_FILE, JSON.stringify(list, null, 2), 'utf8');
}

function createToken() {
    const payload = `${Date.now()}.${crypto.randomBytes(12).toString('hex')}`;
    const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(payload).digest('hex');
    return `${payload}.${sig}`;
}

function verifyToken(token) {
    if (!token || typeof token !== 'string') return false;
    const parts = token.split('.');
    if (parts.length !== 3) return false;
    const payload = `${parts[0]}.${parts[1]}`;
    const expected = crypto.createHmac('sha256', TOKEN_SECRET).update(payload).digest('hex');
    try {
        return crypto.timingSafeEqual(Buffer.from(parts[2], 'hex'), Buffer.from(expected, 'hex'));
    } catch (_) {
        return false;
    }
}

function requireAdmin(req, res, next) {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    if (!verifyToken(token)) {
        return res.status(401).json({ message: 'Требуется авторизация' });
    }
    next();
}

// Страница закрытой админ-панели /admin
app.get('/admin', (req, res) => {
    res.sendFile(path.join(ROOT_DIR, 'admin.html'));
});

// Авторизация в админ-панели
app.post('/api/admin/login', (req, res) => {
    const { password } = req.body || {};
    if (!password || String(password) !== ADMIN_PASSWORD) {
        return res.status(401).json({ message: 'Неверный пароль' });
    }
    res.json({ token: createToken() });
});

// Получение всех записей (только для администратора)
app.get('/api/admin/bookings', requireAdmin, (req, res) => {
    const bookings = readBookings().map((b) => ({
        ...b,
        status: b.status || 'new',
        note: b.note || '',
        createdIso: b.createdIso || new Date(b.id || Date.now()).toISOString()
    }));
    bookings.sort((a, b) => (b.id || 0) - (a.id || 0));
    res.json(bookings);
});

// Обновление статуса или заметки записи (Новая / Подтверждена / Отменена)
app.patch('/api/admin/bookings/:id', requireAdmin, (req, res) => {
    const id = Number(req.params.id);
    const { status, note } = req.body || {};
    const validStatuses = ['new', 'confirmed', 'cancelled'];

    if (status !== undefined && !validStatuses.includes(status)) {
        return res.status(400).json({ message: 'Некорректный статус' });
    }

    const bookings = readBookings();
    const idx = bookings.findIndex((b) => Number(b.id) === id);
    if (idx === -1) {
        return res.status(404).json({ message: 'Запись не найдена' });
    }

    if (status !== undefined) bookings[idx].status = status;
    if (note !== undefined) bookings[idx].note = String(note).trim();
    bookings[idx].updatedAt = new Date().toLocaleString('ru-RU');

    writeBookings(bookings);
    res.json({ message: 'Запись обновлена', booking: bookings[idx] });
});

// Удаление записи
app.delete('/api/admin/bookings/:id', requireAdmin, (req, res) => {
    const id = Number(req.params.id);
    const bookings = readBookings();
    const filtered = bookings.filter((b) => Number(b.id) !== id);
    if (filtered.length === bookings.length) {
        return res.status(404).json({ message: 'Запись не найдена' });
    }
    writeBookings(filtered);
    res.json({ message: 'Запись удалена' });
});

// Публичный маршрут для приёма заявок с формы записи на сайте
app.post('/api/book', (req, res) => {
    const { name, phone, service, date } = req.body || {};

    if (!name || !phone) {
        return res.status(400).json({ message: 'Заполните имя и телефон' });
    }

    const now = new Date();
    const newBooking = {
        id: now.getTime(),
        name: String(name).trim(),
        phone: String(phone).trim(),
        service: service ? String(service).trim() : 'Консультация',
        date: date ? String(date).trim() : 'Не указано',
        status: 'new',
        note: '',
        createdIso: now.toISOString(),
        createdAt: now.toLocaleString('ru-RU', {
            day: '2-digit',
            month: '2-digit',
            year: 'numeric',
            hour: '2-digit',
            minute: '2-digit'
        })
    };

    const bookings = readBookings();
    bookings.push(newBooking);
    writeBookings(bookings);

    console.log('Новая запись:', newBooking);
    res.status(201).json({ message: 'Заявка успешно принята!', booking: newBooking });
});

// Раздача главного сайта (index.html), исключая прямой доступ к admin.html в обход /admin не требуется, но закрываем папку backend
app.use('/backend', (req, res) => res.status(403).end());
app.use(express.static(ROOT_DIR));

app.listen(PORT, '0.0.0.0', () => {
    console.log(`Сервер косметологии запущен: http://localhost:${PORT}`);
    console.log(`Админ-панель:                http://localhost:${PORT}/admin (пароль: ${ADMIN_PASSWORD})`);
});
