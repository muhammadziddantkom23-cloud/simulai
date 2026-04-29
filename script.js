/* ============================================================
   ZIDDAN.STEGO — script.js  v6
   ElGamal (BigInt penuh) + LSB Steganografi (Canvas API)
   4-Page SPA: Menu · Enkripsi+Hiding · Dekripsi+Ekstraksi
               · Histogram + PSNR & MSE

   SESUAI Python enkirp(3).py:
   - p & g di-GENERATE OTOMATIS oleh sistem (safe prime, min 300)
   - k acak antara 2 s/d p-2  (BigInt aman crypto.getRandomValues)
   - Enkripsi : b = (s * M) % p
   - Dekripsi : s_inv = pow(s, p-2, p)  [Fermat's LT]
                M     = (b * s_inv) % p
   ============================================================ */

'use strict';

/* ═══════════════════════════════════════════════════════════
   NAVIGASI HALAMAN
═══════════════════════════════════════════════════════════ */
function showPage(id) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  const t = document.getElementById(id);
  if (t) { t.classList.add('active'); window.scrollTo({ top: 0, behavior: 'instant' }); }
}
document.getElementById('btn-goto-enk').addEventListener('click',  () => showPage('page-enkripsi'));
document.getElementById('btn-goto-dek').addEventListener('click',  () => showPage('page-dekripsi'));
document.getElementById('btn-goto-hist').addEventListener('click', () => showPage('page-histogram'));
document.getElementById('back-from-enk').addEventListener('click',  () => showPage('page-menu'));
document.getElementById('back-from-dek').addEventListener('click',  () => showPage('page-menu'));
document.getElementById('back-from-hist').addEventListener('click', () => showPage('page-menu'));

/* ═══════════════════════════════════════════════════════════
   BIGINT MATH — identik Python
═══════════════════════════════════════════════════════════ */

/** pow(base, exp, mod) — identik Python built-in pow(b,e,m) */
function modexp(base, exp, mod) {
  base = BigInt(base); exp = BigInt(exp); mod = BigInt(mod);
  if (mod === 1n) return 0n;
  let result = 1n;
  base = base % mod;
  while (exp > 0n) {
    if (exp & 1n) result = result * base % mod;
    exp >>= 1n;
    base = base * base % mod;
  }
  return result;
}

/**
 * Invers modular — Fermat's Little Theorem:  a^{p-2} mod p
 * Identik Python: pow(s, p-2, p)
 */
function modInvFermat(a, p) {
  return modexp(BigInt(a), BigInt(p) - 2n, BigInt(p));
}

/**
 * Random BigInt dalam [min, max)  AMAN untuk angka > MAX_SAFE_INTEGER.
 * Menggunakan crypto.getRandomValues (rejection sampling).
 * Identik Python: random.randint(min, max-1)
 */
function randBigIntRange(min, max) {
  min = BigInt(min); max = BigInt(max);
  const range = max - min;
  if (range <= 0n) return min;
  let bits = 0n;
  let tmp = range - 1n;
  while (tmp > 0n) { tmp >>= 1n; bits++; }
  const byteLen = Number((bits + 7n) / 8n);
  const mask = (1n << bits) - 1n;
  const buf = new Uint8Array(byteLen);
  while (true) {
    crypto.getRandomValues(buf);
    let val = 0n;
    for (const b of buf) val = (val << 8n) | BigInt(b);
    val &= mask;
    if (val < range) return min + val;
  }
}

/** Miller-Rabin primality test — identik Python is_prime(n, k=5) */
function millerRabin(n, k = 5) {
  n = BigInt(n);
  if (n <= 1n) return false;
  if (n === 2n || n === 3n) return true;
  if (n % 2n === 0n) return false;
  let r = 0n, d = n - 1n;
  while (d % 2n === 0n) { r++; d >>= 1n; }
  outer: for (let i = 0; i < k; i++) {
    const a = randBigIntRange(2n, n - 1n);
    let x = modexp(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    for (let j = 0n; j < r - 1n; j++) {
      x = modexp(x, 2n, n);
      if (x === n - 1n) continue outer;
    }
    return false;
  }
  return true;
}

/**
 * Generate safe prime p = 2q+1 di mana p & q keduanya prima.
 * Identik Python: generate_safe_prime(min_val, max_val)
 * Dipanggil dengan min=300, max=9_999_999_999_999
 */
function generateSafePrime(minVal, maxVal) {
  minVal = BigInt(minVal); maxVal = BigInt(maxVal);
  while (true) {
    const q = randBigIntRange(minVal / 2n, maxVal / 2n);
    if (millerRabin(q)) {
      const p = 2n * q + 1n;
      if (millerRabin(p)) return { p, q };
    }
  }
}

/**
 * Cari generator g yang valid untuk safe prime p.
 * Identik Python: while True: g=randint(2,p-2); if g^2≠1 and g^q≠1: break
 */
function findGenerator(p, q) {
  p = BigInt(p); q = BigInt(q);
  while (true) {
    const g = randBigIntRange(2n, p - 1n);
    if (modexp(g, 2n, p) !== 1n && modexp(g, q, p) !== 1n) return g;
  }
}

/* ═══════════════════════════════════════════════════════════
   UI HELPERS
═══════════════════════════════════════════════════════════ */
function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(t._timer);
  t._timer = setTimeout(() => t.classList.remove('show'), 2800);
}

function showError(container, msg) {
  let el = container.querySelector('.error-msg');
  if (!el) {
    el = document.createElement('div');
    el.className = 'error-msg';
    container.appendChild(el);
  }
  el.textContent = '⚠ ' + msg;
  el.style.display = 'block';
}

function clearError(container) {
  const el = container.querySelector('.error-msg');
  if (el) el.style.display = 'none';
}

function escHtml(s) {
  return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

/* ═══════════════════════════════════════════════════════════
   STATE GLOBAL — menyimpan p, q, g hasil generate otomatis
═══════════════════════════════════════════════════════════ */
let ENK_STATE = { p: null, q: null, g: null };

/* ═══════════════════════════════════════════════════════════
   GENERATE P & G OTOMATIS
   Identik Python enkirp(3).py:
     p, q = generate_safe_prime(300, 9_999_999_999_999)
     while True:
       g = randint(2, p-2)
       if pow(g,2,p)!=1 and pow(g,q,p)!=1: break
═══════════════════════════════════════════════════════════ */
document.getElementById('btn-generate-pg').addEventListener('click', async () => {
  const btn = document.getElementById('btn-generate-pg');
  btn.disabled = true;
  btn.textContent = '⟳ Generating...';
  document.getElementById('enk-pg-box').style.display = 'none';

  await new Promise(r => setTimeout(r, 20));

  try {
    const { p, q } = generateSafePrime(300, 9_999_999_999_999);
    const g = findGenerator(p, q);

    ENK_STATE.p = p;
    ENK_STATE.q = q;
    ENK_STATE.g = g;

    document.getElementById('enk-p-display').textContent = p.toString();
    document.getElementById('enk-g-display').textContent = g.toString();
    document.getElementById('enk-pg-box').style.display  = 'flex';

    // Reset enkripsi sebelumnya jika ada
    document.getElementById('enk-pubkey').style.display      = 'none';
    document.getElementById('enk-placeholder').style.display = 'block';
    document.getElementById('enk-cipher-box').style.display  = 'none';
    document.getElementById('btn-copy-cipher').style.display = 'none';
    document.getElementById('enk-result').style.display      = 'none';
    if (document.getElementById('enk-dekripsi-note'))
      document.getElementById('enk-dekripsi-note').style.display = 'none';

    showToast('✓ p dan g berhasil digenerate! Masukkan kunci rahasia x lalu enkripsi.');
  } catch (e) {
    showToast('⚠ Gagal generate: ' + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = '⟳ GENERATE P & G BARU';
  }
});

/* ═══════════════════════════════════════════════════════════
   ENKRIPSI ELGAMAL
   Identik Python enkirp(3).py:
     y = modexp(g, x, p)
     k = random.randint(2, p-2)
     a = modexp(g, k, p)
     s = modexp(y, k, p)
     b = (s * M) % p
═══════════════════════════════════════════════════════════ */
document.getElementById('btn-enkripsi').addEventListener('click', async () => {
  const section = document.getElementById('tab-enkripsi');
  clearError(section);

  if (!ENK_STATE.p || !ENK_STATE.g) {
    showError(section, 'Tekan tombol "GENERATE P & G" terlebih dahulu!');
    return;
  }

  const xVal  = document.getElementById('enk-x').value.trim();
  const pesan = document.getElementById('enk-pesan').value;

  if (!xVal)  { showError(section, 'Isi kunci rahasia x!'); return; }
  if (!pesan) { showError(section, 'Pesan tidak boleh kosong!'); return; }

  const p = ENK_STATE.p;
  const q = ENK_STATE.q;
  const g = ENK_STATE.g;
  const x = BigInt(xVal);

  if (x < 1n)      { showError(section, 'Kunci rahasia x harus ≥ 1!'); return; }
  if (x >= p - 1n) { showError(section, `Kunci rahasia x harus < p-1 (${(p-1n).toString()})!`); return; }

  const btn = document.getElementById('btn-enkripsi');
  btn.disabled = true; btn.textContent = '⟳ Memproses...';
  await new Promise(r => setTimeout(r, 20));

  try {
    const t0 = performance.now();

    // y = g^x mod p
    const y = modexp(g, x, p);
    document.getElementById('enk-y-val').textContent = y.toString();
    document.getElementById('enk-pubkey').style.display = 'flex';

    const tbody = document.getElementById('enk-tbody');
    tbody.innerHTML = '';
    const pairs = [];

    for (let i = 0; i < pesan.length; i++) {
      const char = pesan[i];
      const M    = BigInt(pesan.charCodeAt(i));

      // k acak [2, p-2]  — BigInt aman
      const k = randBigIntRange(2n, p - 1n);   // p-1 eksklusif = max p-2

      const a = modexp(g, k, p);        // a = g^k mod p
      const s = modexp(y, k, p);        // s = y^k mod p
      const b = s * M % p;              // b = (s*M) mod p

      pairs.push([a, b]);

      const tr = document.createElement('tr');
      tr.innerHTML =
        `<td>${i+1}</td>` +
        `<td class="char-col">${escHtml(char)}</td>` +
        `<td class="val-col">${M}</td>` +
        `<td class="val-col">${k}</td>` +
        `<td class="val-col">${a}</td>` +
        `<td class="val-col">${s}</td>` +
        `<td class="val-col">${b}</td>`;
      tbody.appendChild(tr);
    }

    const t1 = performance.now();
    const cipherStr = pairs.map(([a, b]) => `(${a},${b})`).join(' ');

    document.getElementById('enk-cipher-out').textContent = cipherStr;
    document.getElementById('enk-timing').textContent =
      `⏱ Waktu enkripsi: ${((t1-t0)/1000).toFixed(6)} detik`;
    document.getElementById('enk-placeholder').style.display = 'none';
    document.getElementById('enk-cipher-box').style.display  = 'flex';
    document.getElementById('btn-copy-cipher').style.display = 'inline-block';
    document.getElementById('enk-result').style.display      = 'block';

    // Catatan p & x untuk dekripsi
    const noteEl = document.getElementById('enk-dekripsi-note');
    if (noteEl) {
      document.getElementById('enk-note-p').textContent = p.toString();
      document.getElementById('enk-note-x').textContent = x.toString();
      noteEl.style.display = 'block';
    }

    document.getElementById('stego-pesan').value = cipherStr;
    showToast('✓ Enkripsi selesai! Ciphertext otomatis diisi ke kolom Hiding.');
  } finally {
    btn.disabled = false; btn.textContent = 'ENKRIPSI →';
  }
});

document.getElementById('btn-copy-cipher').addEventListener('click', () => {
  const txt = document.getElementById('enk-cipher-out').textContent;
  if (!txt) return;
  navigator.clipboard.writeText(txt)
    .then(() => showToast('✓ Ciphertext disalin ke clipboard!'))
    .catch(() => showToast('⚠ Gagal menyalin. Salin manual.'));
});

/* ═══════════════════════════════════════════════════════════
   UPLOAD ZONE HANDLER
═══════════════════════════════════════════════════════════ */
function setupUploadZone(zoneId, inputId, previewId, fnameId, onLoadedCb) {
  const zone    = document.getElementById(zoneId);
  const input   = document.getElementById(inputId);
  const preview = document.getElementById(previewId);
  const fname   = document.getElementById(fnameId);
  if (!zone || !input) return;

  zone.addEventListener('click', e => { if (e.target !== input) input.click(); });
  zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('drag-over'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('drag-over'));
  zone.addEventListener('drop', e => {
    e.preventDefault(); zone.classList.remove('drag-over');
    const f = e.dataTransfer.files[0];
    if (f && f.type.startsWith('image/')) loadPreview(f, preview, zone, fname, onLoadedCb);
  });
  input.addEventListener('change', () => {
    if (input.files[0]) loadPreview(input.files[0], preview, zone, fname, onLoadedCb);
  });
  const fileBtn = document.getElementById('filebtn-' + zoneId.replace('upload-zone-', ''));
  if (fileBtn) fileBtn.addEventListener('click', () => input.click());
}

function loadPreview(file, previewEl, zone, fnameEl, cb) {
  const reader = new FileReader();
  reader.onload = e => {
    previewEl.src = e.target.result;
    previewEl.style.display = 'block';
    const uc = zone.querySelector('.upload-content');
    if (uc) uc.style.display = 'none';
    zone._dataURL  = e.target.result;
    zone._fileName = file.name;
    if (fnameEl) fnameEl.textContent = file.name;
    if (typeof cb === 'function') cb(e.target.result, file.name);
  };
  reader.readAsDataURL(file);
}

/* ═══════════════════════════════════════════════════════════
   HISTOGRAM ENGINE
═══════════════════════════════════════════════════════════ */
function computeHistogram(pixels) {
  const r = new Uint32Array(256), g = new Uint32Array(256), b = new Uint32Array(256);
  for (let i = 0; i < pixels.length; i += 4) {
    r[pixels[i]]++; g[pixels[i+1]]++; b[pixels[i+2]]++;
  }
  return { r, g, b };
}

function drawHistChannel(canvas, freq, barColor) {
  const rect = canvas.getBoundingClientRect();
  const W = canvas.width  = Math.max(rect.width  || 300, 100);
  const H = canvas.height = Math.max(rect.height || 130, 60);
  const ctx = canvas.getContext('2d');
  ctx.clearRect(0, 0, W, H);
  ctx.fillStyle = '#0d0d0d'; ctx.fillRect(0, 0, W, H);
  const maxVal = Math.max(...freq);
  if (maxVal === 0) return;
  const pL=2, pR=2, pT=4, pB=2, cW=W-pL-pR, cH=H-pT-pB, bW=cW/256;
  ctx.strokeStyle='rgba(255,255,255,0.04)'; ctx.lineWidth=1;
  for (let i=1;i<=3;i++){
    const y=pT+cH*(1-i/4);
    ctx.beginPath(); ctx.moveTo(pL,y); ctx.lineTo(pL+cW,y); ctx.stroke();
  }
  ctx.fillStyle = barColor;
  for (let i=0;i<256;i++){
    const h=(freq[i]/maxVal)*cH;
    ctx.fillRect(pL+i*bW, pT+cH-h, bW, h);
  }
  ctx.strokeStyle='rgba(255,255,255,0.1)'; ctx.lineWidth=1;
  ctx.beginPath(); ctx.moveTo(pL,pT+cH); ctx.lineTo(pL+cW,pT+cH); ctx.stroke();
}

function renderHistogram(dataURL, opts) {
  const {emptyId,contentId,chipDimId,chipPxId,chipMeanId,
         rCanvasId,gCanvasId,bCanvasId,rPeakId,gPeakId,bPeakId} = opts;
  const img = new Image();
  img.onload = () => {
    const oc=document.createElement('canvas');
    oc.width=img.width; oc.height=img.height;
    const octx=oc.getContext('2d'); octx.drawImage(img,0,0);
    const pixels=octx.getImageData(0,0,img.width,img.height).data;
    const hist=computeHistogram(pixels);
    const totalPx=img.width*img.height;
    let sR=0,sG=0,sB=0;
    for(let i=0;i<256;i++){sR+=i*hist.r[i];sG+=i*hist.g[i];sB+=i*hist.b[i];}
    const mean=Math.round((sR+sG+sB)/(totalPx*3));
    const pR=hist.r.indexOf(Math.max(...hist.r));
    const pG=hist.g.indexOf(Math.max(...hist.g));
    const pB=hist.b.indexOf(Math.max(...hist.b));
    document.getElementById(emptyId).style.display   = 'none';
    document.getElementById(contentId).style.display = 'block';
    document.getElementById(chipDimId).textContent   = `${img.width} × ${img.height} px`;
    document.getElementById(chipPxId).textContent    = `${totalPx.toLocaleString()} pixel`;
    document.getElementById(chipMeanId).textContent  = `Mean brightness: ${mean}`;
    document.getElementById(rPeakId).textContent=`Peak: ${pR}`;
    document.getElementById(gPeakId).textContent=`Peak: ${pG}`;
    document.getElementById(bPeakId).textContent=`Peak: ${pB}`;
    setTimeout(()=>{
      drawHistChannel(document.getElementById(rCanvasId),hist.r,'rgba(239,83,80,0.88)');
      drawHistChannel(document.getElementById(gCanvasId),hist.g,'rgba(0,230,118,0.78)');
      drawHistChannel(document.getElementById(bCanvasId),hist.b,'rgba(100,181,246,0.88)');
    },60);
  };
  img.src=dataURL;
}

const HIST_ASLI_OPTS = {
  emptyId:'hist-asli-empty',contentId:'hist-asli-content',
  chipDimId:'hist-asli-chip-dim',chipPxId:'hist-asli-chip-px',chipMeanId:'hist-asli-chip-mean',
  rCanvasId:'hist-asli-r',gCanvasId:'hist-asli-g',bCanvasId:'hist-asli-b',
  rPeakId:'hist-asli-r-peak',gPeakId:'hist-asli-g-peak',bPeakId:'hist-asli-b-peak',
};
const HIST_STEGO_OPTS = {
  emptyId:'hist-stego-empty',contentId:'hist-stego-content',
  chipDimId:'hist-stego-chip-dim',chipPxId:'hist-stego-chip-px',chipMeanId:'hist-stego-chip-mean',
  rCanvasId:'hist-stego-r',gCanvasId:'hist-stego-g',bCanvasId:'hist-stego-b',
  rPeakId:'hist-stego-r-peak',gPeakId:'hist-stego-g-peak',bPeakId:'hist-stego-b-peak',
};

setupUploadZone('upload-zone-h-asli','img-input-h-asli','preview-h-asli','fname-h-asli',
  d=>renderHistogram(d,HIST_ASLI_OPTS));
setupUploadZone('upload-zone-h-stego','img-input-h-stego','preview-h-stego','fname-h-stego',
  d=>renderHistogram(d,HIST_STEGO_OPTS));

document.getElementById('btn-regen-hist-asli').addEventListener('click',()=>{
  const z=document.getElementById('upload-zone-h-asli');
  if(z._dataURL) renderHistogram(z._dataURL,HIST_ASLI_OPTS);
  else showToast('⚠ Belum ada gambar cover.');
});
document.getElementById('btn-regen-hist-stego').addEventListener('click',()=>{
  const z=document.getElementById('upload-zone-h-stego');
  if(z._dataURL) renderHistogram(z._dataURL,HIST_STEGO_OPTS);
  else showToast('⚠ Belum ada gambar stego.');
});

setupUploadZone('upload-zone-hide','img-input-hide','preview-hide','fname-hide');
setupUploadZone('upload-zone-ext','img-input-ext','preview-ext','fname-ext');

/* ═══════════════════════════════════════════════════════════
   STEGANOGRAFI — HIDING
═══════════════════════════════════════════════════════════ */
const MARKER = '###END###';

document.getElementById('btn-hiding').addEventListener('click', () => {
  const zone    = document.getElementById('upload-zone-hide');
  const pesan   = document.getElementById('stego-pesan').value;
  const section = document.getElementById('sub-hiding');
  clearError(section);
  if (!zone._dataURL) { showError(section,'Pilih gambar cover terlebih dahulu!'); return; }
  if (!pesan)          { showError(section,'Masukkan pesan yang ingin disembunyikan!'); return; }

  const t0=performance.now();
  const img=new Image();
  img.onerror=()=>showError(section,'Gagal memuat gambar. Coba file lain.');
  img.onload=()=>{
    const canvas=document.getElementById('stego-canvas');
    canvas.width=img.width; canvas.height=img.height;
    const ctx=canvas.getContext('2d',{willReadFrequently:true});
    // Jangan tambahkan background — biarkan gambar apa adanya
    ctx.drawImage(img,0,0);
    const imageData=ctx.getImageData(0,0,canvas.width,canvas.height);
    const pixels=imageData.data;

    const pesanFinal=pesan+MARKER;
    const encoded=new TextEncoder().encode(pesanFinal);
    const bits=[];
    for(const byte of encoded)
      for(let b=7;b>=0;b--) bits.push((byte>>b)&1);

    // Hitung kapasitas: hanya pixel opak (alpha===255) yang digunakan
    // agar pixel transparan tidak berubah → gambar tetap terlihat sama
    let opaquePxCount=0;
    for(let i=3;i<pixels.length;i+=4) if(pixels[i]===255) opaquePxCount++;
    const capacity=opaquePxCount*3;

    if(bits.length>capacity){
      showError(section,`Pesan terlalu panjang! Kapasitas ~${Math.floor(capacity/8)} karakter.`);
      return;
    }

    // Sisipkan bit HANYA ke channel R,G,B dari pixel yang alpha===255
    // Pixel transparan (alpha<255) dilewati sepenuhnya → tidak berubah
    let bitIdx=0;
    for(let i=0;i<pixels.length&&bitIdx<bits.length;i+=4){
      if(pixels[i+3]!==255) continue; // skip pixel transparan
      // sisipkan ke R, G, B
      if(bitIdx<bits.length) pixels[i]  =(pixels[i]  &0xFE)|bits[bitIdx++];
      if(bitIdx<bits.length) pixels[i+1]=(pixels[i+1]&0xFE)|bits[bitIdx++];
      if(bitIdx<bits.length) pixels[i+2]=(pixels[i+2]&0xFE)|bits[bitIdx++];
    }
    ctx.putImageData(imageData,0,0);
    const t1=performance.now();
    document.getElementById('info-msg-size').textContent  =`${pesan.length} karakter`;
    document.getElementById('info-bits').textContent      =`${bits.length} bit`;
    document.getElementById('info-time-hide').textContent =`${((t1-t0)/1000).toFixed(4)} dtk`;
    document.getElementById('hiding-status-box').style.display='block';
    document.getElementById('hiding-result').style.display    ='block';
    showToast('✓ Pesan berhasil disembunyikan ke gambar!');
  };
  img.src=zone._dataURL;
});

document.getElementById('btn-download-stego').addEventListener('click',()=>{
  const canvas=document.getElementById('stego-canvas');
  if(!canvas.width||!canvas.height){showToast('⚠ Belum ada gambar stego!');return;}
  // Gunakan toDataURL PNG (lossless) — lebih andal dari toBlob untuk menjaga LSB
  const dataURL=canvas.toDataURL('image/png');
  const a=document.createElement('a');
  a.href=dataURL; a.download='stego_output.png';
  document.body.appendChild(a); a.click();
  document.body.removeChild(a);
  showToast('⬇ Download dimulai!');
});

/* ═══════════════════════════════════════════════════════════
   STEGANOGRAFI — EKSTRAKSI
═══════════════════════════════════════════════════════════ */
document.getElementById('btn-ekstraksi').addEventListener('click',()=>{
  const zone=document.getElementById('upload-zone-ext');
  const section=document.getElementById('sub-ekstraksi');
  clearError(section);
  if(!zone._dataURL){showError(section,'Pilih gambar stego terlebih dahulu!');return;}

  const t0=performance.now();
  const img=new Image();
  img.onerror=()=>showError(section,'Gagal memuat gambar stego.');
  img.onload=()=>{
    const canvas=document.createElement('canvas');
    canvas.width=img.width; canvas.height=img.height;
    const ctx=canvas.getContext('2d',{willReadFrequently:true});
    // Tidak ada background — baca pixel apa adanya, identik dengan Hiding
    ctx.drawImage(img,0,0);
    const pixels=ctx.getImageData(0,0,canvas.width,canvas.height).data;
    const bits=[];
    // Baca LSB hanya dari pixel yang alpha===255 (opak)
    // Identik dengan logika Hiding: skip pixel transparan
    for(let i=0;i<pixels.length;i+=4){
      if(pixels[i+3]!==255) continue; // skip pixel transparan
      bits.push(pixels[i]  &1); // R
      bits.push(pixels[i+1]&1); // G
      bits.push(pixels[i+2]&1); // B
    }
    const bytes=[];
    for(let i=0;i+8<=bits.length;i+=8){
      let byte=0;
      for(let b=0;b<8;b++) byte=(byte<<1)|bits[i+b];
      bytes.push(byte);
    }
    const decoded=new TextDecoder('utf-8',{fatal:false}).decode(new Uint8Array(bytes));
    const t1=performance.now();
    const markerIdx=decoded.indexOf(MARKER);
    if(markerIdx!==-1){
      const pesan=decoded.substring(0,markerIdx);
      document.getElementById('ext-pesan-out').textContent=pesan;
      document.getElementById('ext-timing').textContent=
        `⏱ Waktu ekstraksi: ${((t1-t0)/1000).toFixed(6)} detik`;
      document.getElementById('ekstraksi-result').style.display='block';
      document.getElementById('ext-status-init').style.display ='none';
      document.getElementById('dek-cipher').value=pesan;
      showToast('✓ Pesan diekstrak! Otomatis diisi ke kolom Dekripsi.');
    }else{
      document.getElementById('ekstraksi-result').style.display='none';
      showError(section,'Marker tidak ditemukan. Pastikan file stego PNG valid.');
    }
  };
  img.src=zone._dataURL;
});

/* ═══════════════════════════════════════════════════════════
   DEKRIPSI ELGAMAL
   Identik Python:
     s     = pow(a, x, p)          ← a^x mod p
     s_inv = pow(s, p-2, p)        ← Fermat's Little Theorem
     M     = (b * s_inv) % p
     char  = chr(M)
═══════════════════════════════════════════════════════════ */
document.getElementById('btn-dekripsi').addEventListener('click', async () => {
  const section=document.getElementById('tab-dekripsi');
  clearError(section);

  const pVal=document.getElementById('dek-p').value.trim();
  const xVal=document.getElementById('dek-x').value.trim();
  const raw  =document.getElementById('dek-cipher').value.trim();

  if(!pVal||!xVal){showError(section,'Isi nilai p dan x terlebih dahulu!');return;}

  const p=BigInt(pVal);
  const x=BigInt(xVal);

  if(p<2n){showError(section,'p harus bilangan prima ≥ 2!');return;}
  if(x<1n){showError(section,'Kunci rahasia x harus ≥ 1!');return;}
  if(!raw) {showError(section,'Ciphertext tidak boleh kosong!');return;}

  const nums=raw.match(/\d+/g);
  if(!nums||nums.length%2!==0){
    showError(section,'Format salah! Ciphertext harus berupa pasangan angka (a,b).');return;
  }

  const pairs=[];
  for(let i=0;i<nums.length;i+=2)
    pairs.push([BigInt(nums[i]),BigInt(nums[i+1])]);

  const btn=document.getElementById('btn-dekripsi');
  btn.disabled=true; btn.textContent='⟳ Mendekripsi...';
  await new Promise(r=>setTimeout(r,20));

  try{
    const t0=performance.now();
    const tbody=document.getElementById('dek-tbody');
    tbody.innerHTML='';
    let plaintext='';

    for(let i=0;i<pairs.length;i++){
      const [a,b]=pairs[i];

      // s = a^x mod p  (identik Python: s = modexp(a, x, p))
      const s=modexp(a,x,p);

      // s_inv = s^(p-2) mod p  (Fermat's LT — identik Python: pow(s, p-2, p))
      const s_inv=modInvFermat(s,p);

      // M = (b * s_inv) mod p
      const M=b*s_inv%p;

      let char;
      try{char=String.fromCodePoint(Number(M));}catch{char='?';}
      plaintext+=char;

      const tr=document.createElement('tr');
      tr.innerHTML=
        `<td>${i+1}</td>`+
        `<td class="val-col">(${a}, ${b})</td>`+
        `<td class="val-col">${s}</td>`+
        `<td class="val-col">${s_inv}</td>`+
        `<td class="val-col">${M}</td>`+
        `<td class="char-col">${escHtml(char)}</td>`;
      tbody.appendChild(tr);
    }

    const t1=performance.now();
    document.getElementById('dek-plain-out').textContent=plaintext;
    document.getElementById('dek-timing').textContent=
      `⏱ Waktu dekripsi: ${((t1-t0)/1000).toFixed(6)} detik`;
    document.getElementById('dek-placeholder').style.display='none';
    document.getElementById('dek-plain-box').style.display  ='flex';
    document.getElementById('dek-result').style.display     ='block';
    showToast('✓ Dekripsi selesai!');
  }finally{
    btn.disabled=false; btn.textContent='DEKRIPSI →';
  }
});

/* ═══════════════════════════════════════════════════════════
   PSNR & MSE
═══════════════════════════════════════════════════════════ */
document.getElementById('btn-hitung-psnr').addEventListener('click',()=>{
  const zA=document.getElementById('upload-zone-h-asli');
  const zS=document.getElementById('upload-zone-h-stego');
  if(!zA._dataURL){showToast('⚠ Upload gambar ASLI terlebih dahulu!');return;}
  if(!zS._dataURL){showToast('⚠ Upload gambar STEGO terlebih dahulu!');return;}

  const t0=performance.now();
  const iA=new Image(),iS=new Image();
  let loaded=0;

  function onBoth(){
    if(++loaded<2) return;
    if(iA.width!==iS.width||iA.height!==iS.height){
      showToast('⚠ Dimensi kedua gambar harus sama!');return;
    }
    const W=iA.width,H=iA.height;
    const cA=document.createElement('canvas'); cA.width=W; cA.height=H;
    cA.getContext('2d').drawImage(iA,0,0);
    const dA=cA.getContext('2d').getImageData(0,0,W,H).data;
    const cS=document.createElement('canvas'); cS.width=W; cS.height=H;
    cS.getContext('2d').drawImage(iS,0,0);
    const dS=cS.getContext('2d').getImageData(0,0,W,H).data;
    let sumSq=0,count=0;
    for(let i=0;i<dA.length;i++){
      if((i+1)%4===0) continue;
      const d=dA[i]-dS[i]; sumSq+=d*d; count++;
    }
    const mse =sumSq/count;
    const psnr=mse===0?Infinity:20*Math.log10(255/Math.sqrt(mse));
    const t1=performance.now();
    let interpText,badgeClass,badgeText;
    if(!isFinite(psnr)){
      interpText='Gambar identik — tidak ada perbedaan pixel.';
      badgeClass='badge-identical';badgeText='IDENTIK';
    }else if(psnr>40){
      interpText='Kualitas sangat baik — perbedaan tidak terlihat secara visual.';
      badgeClass='badge-excellent';badgeText='SANGAT BAIK';
    }else if(psnr>30){
      interpText='Kualitas bagus — perbedaan sangat kecil dan dapat diterima.';
      badgeClass='badge-good';badgeText='BAGUS';
    }else{
      interpText='Kualitas menurun — noise mulai terdeteksi.';
      badgeClass='badge-low';badgeText='MENURUN';
    }
    document.getElementById('psnr-mse-val').textContent   =mse.toFixed(6);
    document.getElementById('psnr-psnr-val').textContent  =isFinite(psnr)?psnr.toFixed(4)+' dB':'∞ dB';
    document.getElementById('psnr-interp-text').textContent=interpText;
    const badge=document.getElementById('psnr-interp-badge');
    badge.textContent=badgeText; badge.className='metric-badge '+badgeClass;
    document.getElementById('psnr-detail-fname-asli').textContent  =zA._fileName||'—';
    document.getElementById('psnr-detail-fname-stego').textContent =zS._fileName||'—';
    document.getElementById('psnr-detail-dim').textContent         =`${W} × ${H} px`;
    document.getElementById('psnr-detail-totalpx').textContent     =`${(W*H).toLocaleString()} pixel`;
    document.getElementById('psnr-detail-time').textContent        =`${((t1-t0)/1000).toFixed(4)} detik`;
    document.getElementById('psnr-result').style.display='block';
    showToast('✓ PSNR & MSE berhasil dihitung!');
  }
  iA.onload=onBoth; iS.onload=onBoth;
  iA.onerror=()=>showToast('⚠ Gagal memuat gambar asli.');
  iS.onerror=()=>showToast('⚠ Gagal memuat gambar stego.');
  iA.src=zA._dataURL; iS.src=zS._dataURL;
});
