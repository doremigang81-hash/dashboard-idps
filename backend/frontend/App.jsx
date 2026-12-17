import React, { useState, useEffect, useCallback } from 'react';
import {
  login, logout, me, getStats, getLogs, getAudit, getUsers, getFirewall, pulihkan, ujiSerangan,
} from './idpsApi.js';

const theme = {
  bg: '#060913', sidebarBg: '#0b1120', cardBorder: '#1f2937',
  textMain: '#f9fafb', textMuted: '#9ca3af', accent: '#3b82f6',
  red: '#ef4444', green: '#10b981', amber: '#f59e0b',
};

const card = { backgroundColor: theme.sidebarBg, border: `1px solid ${theme.cardBorder}`, borderRadius: '12px' };
const th = { padding: '12px' };
const mono = { fontFamily: '"Fira Code", monospace' };

function App() {
  // ─── AUTENTIKASI ───
  const [isLoggedIn, setIsLoggedIn] = useState(false);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [userSession, setUserSession] = useState({ nama: '', role: '' });
  const [loginError, setLoginError] = useState('');

  // ─── NAVIGASI ───
  const [activeMenu, setActiveMenu] = useState('dashboard');

  // ─── DATA DARI BACKEND (semua nyata, dari database) ───
  const [stats, setStats] = useState({ total_dicegah: 0, sql_injection: 0, brute_force: 0, blokir_aktif: 0 });
  const [logs, setLogs] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [firewall, setFirewall] = useState({ rules: [], blokir_aktif: [] });
  const [users, setUsers] = useState({ list: [], error: '' });
  const [loading, setLoading] = useState(true);
  const [online, setOnline] = useState(true);
  const [testResult, setTestResult] = useState(null);

  const setSession = (u) => {
    setUserSession({ nama: u.full_name, role: u.role === 'admin' ? 'Admin' : 'Operator' });
    setIsLoggedIn(true);
  };

  // Font
  useEffect(() => {
    const link = document.createElement('link');
    link.href = 'https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=Fira+Code:wght@400;500;600&display=swap';
    link.rel = 'stylesheet';
    document.head.appendChild(link);
  }, []);

  // Pulihkan sesi saat halaman dimuat ulang (cookie sesi masih berlaku)
  useEffect(() => {
    me().then((r) => { if (r.ok) setSession(r.data.user); }).catch(() => {});
  }, []);

  const fetchData = useCallback(async () => {
    try {
      const [s, l, a] = await Promise.all([getStats(), getLogs(50), getAudit()]);
      if (s.status === 401) { setIsLoggedIn(false); return; }   // sesi habis
      if (s.ok) setStats(s.data);
      if (l.ok) setLogs(l.data.logs);
      if (a.ok) setAuditLogs(a.data.audit);
      setOnline(true);
      setLoading(false);
    } catch (err) {
      setOnline(false);          // server backend tidak terjangkau
    }
  }, []);

  // Polling otomatis tiap 3 detik selama login
  useEffect(() => {
    if (!isLoggedIn) return;
    fetchData();
    const t = setInterval(fetchData, 3000);
    return () => clearInterval(t);
  }, [isLoggedIn, fetchData]);

  // Data menu Firewall / Pengguna dimuat saat menu dibuka
  useEffect(() => {
    if (!isLoggedIn) return;
    if (activeMenu === 'firewall') {
      getFirewall().then((r) => { if (r.ok) setFirewall(r.data); }).catch(() => {});
    }
    if (activeMenu === 'pengguna') {
      getUsers().then((r) => setUsers(r.ok ? { list: r.data.users, error: '' }
        : { list: [], error: r.data.message || 'Akses ditolak.' })).catch(() => {});
    }
  }, [activeMenu, isLoggedIn]);

  const handleLogin = async (e) => {
    e.preventDefault();
    setLoginError('');
    try {
      const r = await login(username, password);
      if (r.ok) {
        setSession(r.data.user);
        setPassword('');
      } else {
        setLoginError(r.data.message || 'Login gagal.');
      }
    } catch (err) {
      setLoginError('Koneksi ke server backend terputus! Pastikan server PHP (port 8000) menyala.');
    }
  };

  const handleLogout = async () => {
    try { await logout(); } catch (e) { /* abaikan */ }
    setIsLoggedIn(false);
    setUserSession({ nama: '', role: '' });
    setUsername(''); setPassword(''); setShowPassword(false);
    setActiveMenu('dashboard');
    setLogs([]); setAuditLogs([]); setLoading(true);
  };

  const handleUnban = async (log) => {
    const reason = window.prompt(`Alasan memulihkan akses ${log.ip}? (min. 5 karakter)`);
    if (!reason) return;
    try {
      const r = await pulihkan(log.id, reason);
      alert(r.ok ? `Akses untuk ${log.ip} dipulihkan. Blokir dibuka: ${r.data.blokir_dibuka}` : (r.data.message || 'Gagal memulihkan.'));
      fetchData();
    } catch (e) {
      alert('Server backend tidak terjangkau.');
    }
  };

  // Mengirim request serangan sungguhan ke backend. Hasil 403 datang dari server, bukan dari React.
  const handleRealTest = async () => {
    setTestResult('Menjalankan uji...');
    try {
      const hasil = await ujiSerangan();
      setTestResult(hasil.map((h) => `${h.diblokir ? 'DIBLOKIR' : 'LOLOS'} (HTTP ${h.status}): ${h.payload}`).join('\n'));
      fetchData();
    } catch (e) {
      setTestResult('Gagal: server backend tidak terjangkau.');
    }
  };

  const badge = (status) => (status === 'dipulihkan' ? theme.green : theme.red);

  // ─── HALAMAN LOGIN ───
  if (!isLoggedIn) {
    const inputStyle = { width: '100%', boxSizing: 'border-box', padding: '14px 16px', borderRadius: '8px', backgroundColor: theme.bg, border: `1px solid ${theme.cardBorder}`, color: '#ffffff', fontFamily: 'inherit', fontSize: '14px' };
    const label = { display: 'block', fontSize: '11px', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.75px', marginBottom: '8px', color: theme.textMuted };
    return (
      <div style={{ fontFamily: '"Inter", sans-serif', backgroundColor: theme.bg, minHeight: '100vh', display: 'flex', justifyContent: 'center', alignItems: 'center', color: theme.textMain, padding: '20px' }}>
        <div style={{ width: '100%', maxWidth: '420px', padding: '45px 40px', borderRadius: '16px', backgroundColor: theme.sidebarBg, border: `1px solid ${theme.cardBorder}`, boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.7)' }}>
          <div style={{ textAlign: 'center', marginBottom: '35px' }}>
            <h2 style={{ margin: 0, fontSize: '24px', fontWeight: 800, letterSpacing: '-0.5px' }}>Keamanan Siber Bea Cukai</h2>
            <p style={{ margin: '6px 0 0 0', fontSize: '13px', color: theme.textMuted }}>Otorisasi Konsol IDPS Bea Cukai Kota Langsa</p>
          </div>

          {loginError && <div style={{ border: `1px solid ${theme.red}`, color: theme.red, padding: '12px 16px', borderRadius: '8px', fontSize: '13px', marginBottom: '25px', backgroundColor: 'rgba(239, 68, 68, 0.05)', fontWeight: 500 }}>Pemberitahuan: {loginError}</div>}

          <form onSubmit={handleLogin} style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
            <div>
              <label style={label}>Nama Pengguna</label>
              <input type="text" value={username} onChange={(e) => setUsername(e.target.value)} required style={inputStyle} placeholder="Masukkan ID Petugas" autoComplete="username" />
            </div>
            <div>
              <label style={label}>Kata Sandi Keamanan</label>
              <div style={{ position: 'relative', width: '100%' }}>
                <input type={showPassword ? 'text' : 'password'} value={password} onChange={(e) => setPassword(e.target.value)} required style={{ ...inputStyle, padding: '14px 70px 14px 16px' }} placeholder="Masukkan kata sandi" autoComplete="current-password" />
                <button type="button" onClick={() => setShowPassword(!showPassword)} style={{ position: 'absolute', right: '14px', top: '50%', transform: 'translateY(-50%)', background: 'none', border: 'none', color: theme.textMuted, cursor: 'pointer', fontSize: '12px', fontWeight: 600 }}>
                  {showPassword ? 'SEMBUNYI' : 'LIHAT'}
                </button>
              </div>
            </div>
            <button type="submit" style={{ width: '100%', padding: '14px', backgroundColor: theme.accent, color: '#ffffff', border: 'none', borderRadius: '8px', fontWeight: 700, cursor: 'pointer', fontSize: '14px', marginTop: '10px', boxShadow: '0 4px 12px rgba(59, 130, 246, 0.3)' }}>MASUK KONSOL KEAMANAN</button>
          </form>
        </div>
      </div>
    );
  }

  // ─── HALAMAN SETELAH LOGIN ───
  const menus = [['dashboard', 'Dashboard Utama'], ['firewall', 'Kebijakan Firewall'], ['pengguna', 'Manajemen Pengguna']];
  const isAdmin = userSession.role === 'Admin';

  return (
    <div style={{ fontFamily: '"Inter", sans-serif', backgroundColor: theme.bg, minHeight: '100vh', display: 'flex', color: theme.textMain }}>
      <aside style={{ width: '260px', backgroundColor: theme.sidebarBg, borderRight: `1px solid ${theme.cardBorder}`, display: 'flex', flexDirection: 'column', justifyContent: 'space-between', flexShrink: 0 }}>
        <div>
          <div style={{ padding: '30px 24px', borderBottom: `1px solid ${theme.cardBorder}` }}>
            <div style={{ fontWeight: 800, fontSize: '16px', letterSpacing: '-0.3px' }}>KONSOL IDPS</div>
            <div style={{ fontSize: '11px', color: theme.textMuted, marginTop: '2px' }}>Bea Cukai Kota Langsa</div>
          </div>
          <nav style={{ padding: '20px 16px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {menus.map(([key, text]) => (
              <button key={key} type="button" onClick={() => setActiveMenu(key)}
                style={{ width: '100%', textAlign: 'left', border: 'none', padding: '12px 16px', backgroundColor: activeMenu === key ? 'rgba(59, 130, 246, 0.15)' : 'transparent', color: activeMenu === key ? theme.accent : theme.textMuted, borderRadius: '8px', fontWeight: 600, fontSize: '14px', cursor: 'pointer' }}>
                {text}
              </button>
            ))}
          </nav>
        </div>
        <div style={{ padding: '20px', borderTop: `1px solid ${theme.cardBorder}`, backgroundColor: 'rgba(0,0,0,0.2)' }}>
          <div style={{ fontWeight: 600, fontSize: '14px' }}>{userSession.nama}</div>
          <div style={{ fontSize: '12px', color: theme.accent, fontWeight: 500, marginTop: '2px' }}>Peran: {isAdmin ? 'Administrator' : 'Operator'}</div>
          <button onClick={handleLogout} style={{ width: '100%', marginTop: '15px', padding: '8px', borderRadius: '6px', border: `1px solid ${theme.red}`, backgroundColor: 'transparent', color: theme.red, cursor: 'pointer', fontWeight: 600, fontSize: '12px' }}>KELUAR</button>
        </div>
      </aside>

      <main style={{ flex: 1, padding: '40px', boxSizing: 'border-box', overflowY: 'auto' }}>
        {activeMenu === 'dashboard' && (
          <>
            <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '35px' }}>
              <div>
                <h1 style={{ margin: 0, fontSize: '26px', fontWeight: 800, letterSpacing: '-0.5px' }}>Intelijen Ancaman & Respons</h1>
                <p style={{ margin: '5px 0 0 0', fontSize: '14px', color: theme.textMuted }}>Pemantauan serangan pada aplikasi web, diperbarui tiap 3 detik.</p>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', ...card, padding: '8px 16px', borderRadius: '30px' }}>
                <span style={{ width: '8px', height: '8px', backgroundColor: online ? theme.green : theme.red, borderRadius: '50%' }}></span>
                <span style={{ fontSize: '12px', fontWeight: 700, color: online ? theme.green : theme.red, letterSpacing: '0.5px' }}>{online ? 'SISTEM AKTIF' : 'BACKEND TERPUTUS'}</span>
              </div>
            </header>

            <section style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '20px', marginBottom: '30px' }}>
              {[['Total Ancaman Dicegah', stats.total_dicegah, theme.red], ['Kategori: SQL Injection', stats.sql_injection, theme.textMain], ['Kategori: Brute Force', stats.brute_force, theme.textMain]].map(([t, v, c]) => (
                <div key={t} style={{ ...card, padding: '24px' }}>
                  <div style={{ fontSize: '12px', fontWeight: 600, color: theme.textMuted, textTransform: 'uppercase' }}>{t}</div>
                  <div style={{ fontSize: '36px', fontWeight: 800, color: c, marginTop: '8px', ...mono }}>{v}</div>
                </div>
              ))}
            </section>

            <section style={{ display: 'grid', gridTemplateColumns: '2fr 1.1fr', gap: '25px', alignItems: 'start' }}>
              <div style={{ ...card, padding: '25px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px' }}>
                  <h2 style={{ margin: 0, fontSize: '16px', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.3px' }}>Log Ancaman Langsung</h2>
                  {isAdmin ? (
                    <button onClick={handleRealTest} style={{ backgroundColor: 'rgba(59, 130, 246, 0.1)', border: `1px solid ${theme.accent}`, color: theme.accent, padding: '8px 16px', borderRadius: '6px', fontSize: '12px', fontWeight: 600, cursor: 'pointer' }}>Uji Serangan Nyata</button>
                  ) : (
                    <span style={{ fontSize: '11px', color: theme.amber, fontWeight: 600 }}>Mode Pemantauan Terbatas</span>
                  )}
                </div>

                {testResult && (
                  <pre style={{ ...mono, fontSize: '11px', color: theme.textMuted, backgroundColor: theme.bg, padding: '12px', borderRadius: '8px', whiteSpace: 'pre-wrap', margin: '0 0 16px 0' }}>{testResult}</pre>
                )}

                {loading ? (
                  <p style={{ fontSize: '14px', color: theme.textMuted }}>Menghubungkan ke backend...</p>
                ) : logs.length === 0 ? (
                  <div style={{ textAlign: 'center', padding: '60px 0', border: `1px dashed ${theme.cardBorder}`, borderRadius: '8px' }}>
                    <p style={{ fontSize: '13px', color: theme.green, margin: 0, fontWeight: 500 }}>Status Lalu Lintas: Aman (Tidak ada ancaman terdeteksi)</p>
                  </div>
                ) : (
                  <div style={{ overflowX: 'auto' }}>
                    <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left' }}>
                      <thead>
                        <tr style={{ borderBottom: `1px solid ${theme.cardBorder}`, fontSize: '11px', textTransform: 'uppercase', color: theme.textMuted, fontWeight: 700 }}>
                          <th style={th}>Waktu</th><th style={th}>IP Sumber</th><th style={th}>Klasifikasi</th><th style={{ ...th, textAlign: 'right' }}>Tindakan</th>
                        </tr>
                      </thead>
                      <tbody>
                        {logs.map((log) => (
                          <tr key={log.id} style={{ borderBottom: `1px solid ${theme.cardBorder}`, fontSize: '13px' }}>
                            <td style={{ padding: '14px 12px', color: theme.textMuted, fontSize: '12px', ...mono }}>{log.waktu}</td>
                            <td style={{ padding: '14px 12px', fontWeight: 700, ...mono }}>{log.ip}</td>
                            <td style={{ padding: '14px 12px' }}>
                              <span style={{ fontSize: '11px', fontWeight: 600, color: theme.amber, backgroundColor: 'rgba(245, 158, 11, 0.08)', padding: '4px 8px', borderRadius: '4px', border: '1px solid rgba(245, 158, 11, 0.15)' }}>{log.klasifikasi}</span>
                              <div title={log.payload} style={{ ...mono, fontSize: '10px', color: theme.textMuted, marginTop: '6px', maxWidth: '260px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{log.aturan} · {log.payload}</div>
                            </td>
                            <td style={{ padding: '14px 12px', textAlign: 'right' }}>
                              <div style={{ display: 'flex', gap: '12px', alignItems: 'center', justifyContent: 'flex-end' }}>
                                <span style={{ color: badge(log.status), fontWeight: 700, fontSize: '11px', letterSpacing: '0.5px' }}>{log.status === 'dipulihkan' ? 'DIPULIHKAN' : log.tindakan}</span>
                                {isAdmin && log.status !== 'dipulihkan' ? (
                                  <button onClick={() => handleUnban(log)} style={{ backgroundColor: 'transparent', border: `1px solid ${theme.accent}`, color: theme.accent, padding: '4px 10px', borderRadius: '4px', fontSize: '11px', fontWeight: 600, cursor: 'pointer' }}>Pulihkan</button>
                                ) : (
                                  <button disabled style={{ backgroundColor: 'transparent', border: '1px solid #374151', padding: '4px 10px', borderRadius: '4px', fontSize: '11px', color: '#4b5563', cursor: 'not-allowed' }}>Pulihkan</button>
                                )}
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              <div style={{ ...card, padding: '25px', maxHeight: '450px', overflowY: 'auto' }}>
                <h2 style={{ margin: '0 0 6px 0', fontSize: '14px', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.3px', color: theme.accent }}>Log Keamanan Internal</h2>
                <p style={{ fontSize: '12px', color: theme.textMuted, margin: '0 0 20px 0', lineHeight: '1.4' }}>Riwayat aktivitas petugas.</p>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  {auditLogs.map((a, i) => (
                    <div key={i} style={{ padding: '12px', backgroundColor: theme.bg, borderRadius: '8px', borderLeft: `3px solid ${theme.accent}`, fontSize: '11px' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', color: theme.textMuted, marginBottom: '6px', fontWeight: 600, ...mono }}>
                        <span>{a.aktor}</span><span>{a.waktu}</span>
                      </div>
                      <div style={{ color: '#d1d5db', lineHeight: '1.4' }}>{a.pesan}</div>
                    </div>
                  ))}
                </div>
              </div>
            </section>
          </>
        )}

        {activeMenu === 'firewall' && (
          <div style={{ ...card, padding: '30px' }}>
            <h2 style={{ margin: '0 0 8px 0', fontSize: '18px', fontWeight: 800 }}>Daftar Aturan Kebijakan Lalu Lintas</h2>
            <p style={{ margin: '0 0 25px 0', fontSize: '14px', color: theme.textMuted }}>Catatan kebijakan port. Penegakan di level port dilakukan oleh firewall sistem operasi server (ufw/iptables).</p>
            <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left' }}>
              <thead>
                <tr style={{ borderBottom: `1px solid ${theme.cardBorder}`, color: theme.textMuted, fontSize: '12px', textTransform: 'uppercase', fontWeight: 700 }}>
                  <th style={th}>Nama Aturan</th><th style={th}>Port</th><th style={th}>Protokol</th><th style={th}>Aksi</th><th style={{ ...th, textAlign: 'right' }}>Status</th>
                </tr>
              </thead>
              <tbody>
                {firewall.rules.map((r, i) => (
                  <tr key={i} style={{ borderBottom: `1px solid ${theme.cardBorder}`, fontSize: '13px' }}>
                    <td style={{ padding: '16px 12px', fontWeight: 600 }}>{r.name}</td>
                    <td style={{ padding: '16px 12px', color: theme.accent, ...mono }}>{r.port}</td>
                    <td style={{ padding: '16px 12px' }}>{r.protocol}</td>
                    <td style={{ padding: '16px 12px' }}><span style={{ color: r.action === 'BLOCK' ? theme.red : theme.green, fontWeight: 700, fontSize: '11px' }}>{r.action === 'BLOCK' ? 'BLOKIR' : 'IZINKAN'}</span></td>
                    <td style={{ padding: '16px 12px', textAlign: 'right', color: theme.green, fontWeight: 600 }}>{r.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>

            <h3 style={{ margin: '35px 0 12px 0', fontSize: '14px', fontWeight: 700, textTransform: 'uppercase', color: theme.accent }}>Blokir Dinamis Aktif (dibuat otomatis oleh IDPS)</h3>
            {firewall.blokir_aktif.length === 0 ? (
              <p style={{ fontSize: '13px', color: theme.textMuted }}>Tidak ada blokir aktif.</p>
            ) : (
              <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '13px' }}>
                <tbody>
                  {firewall.blokir_aktif.map((b, i) => (
                    <tr key={i} style={{ borderBottom: `1px solid ${theme.cardBorder}` }}>
                      <td style={{ padding: '12px', ...mono }}>{b.kind === 'ip' ? 'IP' : 'Akun'}: {b.target}</td>
                      <td style={{ padding: '12px', color: theme.textMuted }}>{b.reason}</td>
                      <td style={{ padding: '12px', textAlign: 'right', color: theme.amber }}>sisa {Math.max(0, b.sisa_detik)} dtk</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {activeMenu === 'pengguna' && (
          <div style={{ ...card, padding: '30px' }}>
            <h2 style={{ margin: '0 0 8px 0', fontSize: '18px', fontWeight: 800 }}>Daftar Otorisasi Akun Pegawai SOC</h2>
            <p style={{ margin: '0 0 25px 0', fontSize: '14px', color: theme.textMuted }}>Manajemen hak akses konsol IDPS.</p>
            {users.error ? (
              <p style={{ fontSize: '13px', color: theme.amber }}>{users.error}</p>
            ) : (
              <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left' }}>
                <thead>
                  <tr style={{ borderBottom: `1px solid ${theme.cardBorder}`, color: theme.textMuted, fontSize: '12px', textTransform: 'uppercase', fontWeight: 700 }}>
                    <th style={th}>NIP</th><th style={th}>Nama Lengkap</th><th style={th}>ID Pengguna</th><th style={th}>Peran</th><th style={{ ...th, textAlign: 'right' }}>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {users.list.map((u, i) => (
                    <tr key={i} style={{ borderBottom: `1px solid ${theme.cardBorder}`, fontSize: '13px' }}>
                      <td style={{ padding: '16px 12px', color: theme.textMuted, ...mono }}>{u.nip}</td>
                      <td style={{ padding: '16px 12px', fontWeight: 600 }}>{u.nama}</td>
                      <td style={{ padding: '16px 12px', color: theme.accent }}>{u.username}</td>
                      <td style={{ padding: '16px 12px' }}>
                        <span style={{ fontSize: '11px', fontWeight: 600, backgroundColor: u.peran === 'Admin' ? 'rgba(59, 130, 246, 0.1)' : 'rgba(16, 185, 129, 0.1)', color: u.peran === 'Admin' ? theme.accent : theme.green, padding: '4px 8px', borderRadius: '4px' }}>{u.peran}</span>
                      </td>
                      <td style={{ padding: '16px 12px', textAlign: 'right', color: theme.green, fontWeight: 600 }}>{u.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </main>
    </div>
  );
}

export default App;
