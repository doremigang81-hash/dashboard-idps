// Klien API untuk dashboard React (Vite). Salin ke src/ lalu import.
// Atur VITE_API_BASE di .env, mis. http://127.0.0.1:8000/api
const BASE = import.meta.env.VITE_API_BASE || 'http://127.0.0.1:8000/api';

async function call(path, { method = 'GET', body } = {}) {
  const res = await fetch(`${BASE}/${path}`, {
    method,
    credentials: 'include',                       // kirim cookie sesi
    headers: body ? { 'Content-Type': 'application/json' } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}

export const login    = (username, password) => call('login.php',   { method: 'POST', body: { username, password } });
export const logout   = ()                   => call('logout.php',  { method: 'POST', body: {} });
export const me       = ()                   => call('me.php');
export const getStats = ()                   => call('stats.php');
export const getLogs  = (limit = 50)         => call(`logs.php?limit=${limit}`);
export const getAudit = ()                   => call('audit.php');
export const getUsers = ()                   => call('users.php');
export const getFirewall = ()                => call('firewall.php');
export const pulihkan = (log_id, reason)     => call('unblock.php', { method: 'POST', body: { log_id, reason } });

// Pengganti tombol "Picu Simulasi": kirim payload serangan sungguhan ke backend.
// Hasilnya (diblokir / tidak) datang dari server, bukan dari kode React.
export async function ujiSerangan() {
  const payloads = [
    "admin' OR '1'='1' --",
    "x' UNION SELECT user,pass FROM users --",
    "1; DROP TABLE users",
  ];
  const hasil = [];
  for (const p of payloads) {
    const r = await login(p, 'x');
    hasil.push({ payload: p, status: r.status, diblokir: r.status === 403 });
  }
  return hasil;
}

// Polling dashboard tiap 5 detik. Kembalikan fungsi untuk berhenti.
export function polling(onData, ms = 5000) {
  const tick = async () => {
    const [s, l, a] = await Promise.all([getStats(), getLogs(50), getAudit()]);
    onData({ stats: s.data, logs: l.data.logs || [], audit: a.data.audit || [] });
  };
  tick();
  const id = setInterval(tick, ms);
  return () => clearInterval(id);
}
