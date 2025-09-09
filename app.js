/* Sealcrypt — AES-GCM 256 + PBKDF2/SHA-256 (Web Crypto API) */
/* v2: Auto-detect, password meter, aggressive wipe, how-it-works */
const $ = (q) => document.querySelector(q);
const inputEl = $('#input');
const outputEl = $('#output');
const passEl = $('#pass');
const iterEl = $('#iterations');
const toastEl = $('#toast');
const pwBar = $('#pwBar');
const pwLabel = $('#pwLabel');
const pwInfo = $('#pwInfo');

$('#togglePass').addEventListener('click', () => {
  passEl.type = passEl.type === 'password' ? 'text' : 'password';
});

$('#genPass').addEventListener('click', () => {
  const rnd = crypto.getRandomValues(new Uint8Array(32)); // 32 bytes = 256 bits
  passEl.value = base64UrlEncode(rnd);
  updatePwMeter();
  flash('Senha forte gerada.');
  rnd.fill(0);
});

$('#encryptBtn').addEventListener('click', async () => {
  await encryptFlow();
});
$('#decryptBtn').addEventListener('click', async () => {
  await decryptFlow();
});
$('#autoBtn').addEventListener('click', async () => {
  await autoFlow();
});

$('#uploadBtn').addEventListener('click', () => $('#fileInput').click());
$('#fileInput').addEventListener('change', async (ev) => {
  const file = ev.target.files?.[0];
  if(!file) return;
  const txt = await file.text();
  inputEl.value = txt;
  flash(`Arquivo carregado: ${file.name}`);
});

$('#copyBtn').addEventListener('click', async () => {
  if(!outputEl.value) return;
  await navigator.clipboard.writeText(outputEl.value);
  flash('Copiado para a área de transferência.');
});

$('#downloadBtn').addEventListener('click', () => {
  if(!outputEl.value) return;
  const blob = new Blob([outputEl.value], { type: 'application/json' });
  const a = document.createElement('a');
  const date = new Date();
  const ts = date.toISOString().replace(/[:.]/g,'-');
  a.href = URL.createObjectURL(blob);
  a.download = `sealcrypt-${ts}.seal`;
  document.body.appendChild(a);
  a.click();
  URL.revokeObjectURL(a.href);
  a.remove();
  flash('Download iniciado.');
});

$('#clearBtn').addEventListener('click', () => {
  secureClearTextarea(inputEl);
  secureClearTextarea(outputEl);
  flash('Campos limpos.');
});

$('#wipeBtn').addEventListener('click', async () => {
  await aggressiveWipe();
  flash('Wipe de memória executado (best-effort).');
});

// Atualiza o medidor conforme digita
passEl.addEventListener('input', updatePwMeter);
iterEl.addEventListener('change', () => {
  // Recalcula estimativas de tempo ao mudar iterações
  updatePwMeter();
});

// Ajusta link do repositório (coloque seu usuário abaixo)
(() => {
  const username = 'Vineess'; // <— troque se necessário
  const repo = 'sealcrypt';
  const url = `https://github.com/${username}/${repo}`;
  const link = document.getElementById('repoLink');
  link.href = url;
})();

/* ------------ Fluxos ------------ */
async function encryptFlow(){
  try{
    const text = inputEl.value || '';
    const pass = passEl.value || '';
    const iterations = clampIterations(parseInt(iterEl.value, 10));
    if(!text.trim()) return flash('Nada para criptografar.');
    if(pass.length < 8) return flash('Use uma senha com 12+ caracteres (mín. 8).');

    const sealed = await sealText(text, pass, iterations);
    outputEl.value = sealed;
    flash('Texto criptografado com sucesso.');
  }catch(err){
    console.error(err);
    flash('Falha ao criptografar.', true);
  }
}

async function decryptFlow(){
  try{
    const sealed = inputEl.value || '';
    const pass = passEl.value || '';
    if(!sealed.trim()) return flash('Cole o JSON Sealcrypt para descriptografar.');
    const opened = await openSeal(sealed, pass);
    outputEl.value = opened;
    flash('Texto descriptografado com sucesso.');
  }catch(err){
    console.error(err);
    flash('Falha ao descriptografar. Verifique senha/JSON.', true);
  }
}

async function autoFlow(){
  const raw = (inputEl.value || '').trim();
  if(!raw){ return flash('Entrada vazia.'); }
  if(isLikelySealcryptJSON(raw)){
    flash('Detectado pacote Sealcrypt. Tentando descriptografar…');
    await decryptFlow();
  }else{
    flash('Entrada parece texto. Tentando criptografar…');
    await encryptFlow();
  }
}

/* ------------ Cripto utilidades ------------ */
function clampIterations(n){
  if (!Number.isFinite(n) || n < 100000) return 250000;
  if (n > 1000000) return 1000000;
  return Math.round(n);
}

async function sealText(plaintext, password, iterations){
  const enc = new TextEncoder();
  const data = enc.encode(plaintext);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const key = await deriveAesGcmKey(password, salt, iterations);

  const ctBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    data
  );

  const payload = {
    v: 1,
    alg: 'AES-GCM',
    kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations, salt: base64UrlEncode(salt) },
    iv: base64UrlEncode(iv),
    ct: base64UrlEncode(new Uint8Array(ctBuf)),
  };

  // limpeza básica
  zeroArray(salt); zeroArray(iv); zeroArray(data);

  return JSON.stringify(payload, null, 2);
}

async function openSeal(json, password){
  let payload;
  try{
    payload = JSON.parse(json);
  }catch(e){
    throw new Error('JSON inválido.');
  }

  if(payload?.alg !== 'AES-GCM' || payload?.kdf?.name !== 'PBKDF2'){
    throw new Error('Formato/algoritmo não suportado.');
  }

  const iterations = clampIterations(Number(payload.kdf.iterations));
  const salt = base64UrlDecode(payload.kdf.salt);
  const iv = base64UrlDecode(payload.iv);
  const ct = base64UrlDecode(payload.ct);

  const key = await deriveAesGcmKey(password, salt, iterations);

  const ptBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    key,
    ct
  );

  const dec = new TextDecoder();
  const text = dec.decode(ptBuf);

  // limpeza básica
  zeroArray(salt); zeroArray(iv); zeroArray(ct);

  return text;
}

async function deriveAesGcmKey(password, salt, iterations){
  const enc = new TextEncoder();
  const passBytes = enc.encode(password);

  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    passBytes,
    'PBKDF2',
    false,
    ['deriveKey']
  );

  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt','decrypt']
  );

  zeroArray(passBytes);
  return key;
}

/* ------------ Base64-url helpers ------------ */
function base64UrlEncode(bytes){
  return btoa(bytesToLatin1(bytes))
    .replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
function base64UrlDecode(b64url){
  const b64 = b64url.replace(/-/g,'+').replace(/_/g,'/') + paddingFor(b64url);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for(let i=0;i<bin.length;i++) out[i] = bin.charCodeAt(i);
  return out;
}
function paddingFor(s){ return s.length % 4 === 2 ? '==' : s.length % 4 === 3 ? '=' : ''; }
function bytesToLatin1(bytes){
  let s = '';
  const CHUNK = 0x8000;
  for(let i=0; i<bytes.length; i+=CHUNK){
    s += String.fromCharCode.apply(null, bytes.subarray(i, i+CHUNK));
  }
  return s;
}

/* ------------ Heurísticas & UI ------------ */
function isLikelySealcryptJSON(s){
  // rápido: evita tentar parsear qualquer texto grande
  if(s.length < 10) return false;
  try{
    const j = JSON.parse(s);
    return j && j.alg === 'AES-GCM' && j.kdf?.name === 'PBKDF2' && typeof j.ct === 'string';
  }catch{
    return false;
  }
}

let toastTimer;
function flash(msg, error=false){
  toastEl.style.display = 'block';
  toastEl.textContent = msg;
  toastEl.style.color = error ? '#ffe0e0' : '#dfffe7';
  toastEl.style.background = error
    ? 'rgba(231, 76, 60, .12)'
    : 'rgba(46, 204, 113, .12)';
  toastEl.style.borderColor = error
    ? 'rgba(231, 76, 60, .45)'
    : 'rgba(46, 204, 113, .4)';
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { toastEl.style.display = 'none'; }, 3500);
}

/* PW strength (lightweight, sem libs externas) */
function updatePwMeter(){
  const pass = passEl.value || '';
  const iterations = clampIterations(parseInt(iterEl.value, 10));
  const est = estimatePassword(pass);
  const pct = [0,25,50,75,100][est.score];
  pwBar.style.width = pct + '%';
  pwLabel.textContent = est.label;
  const time = estimateHashTime(pass.length, iterations, est.charset);
  pwInfo.textContent = time ? `~${time} p/ tentar 10^10/s` : '';
  $('#pwMeter').setAttribute('aria-hidden', pass ? 'false' : 'true');
}
function estimatePassword(pw){
  // score 0..4: considera tamanho, variedade de charset e padrões simples
  const len = pw.length;
  let classes = 0;
  if(/[a-z]/.test(pw)) classes++;
  if(/[A-Z]/.test(pw)) classes++;
  if(/[0-9]/.test(pw)) classes++;
  if(/[^a-zA-Z0-9]/.test(pw)) classes++;

  // penalidades simples
  let penalty = 0;
  if(/(.)\1{2,}/.test(pw)) penalty++;       // repetições aaa
  if(/(1234|abcd|qwer|password|senha)/i.test(pw)) penalty+=2;
  if(len < 8) return { score: 0, label: 'Muito fraca', charset: 26 };

  let score = 1; // base se >=8
  if(len >= 12) score++;
  if(len >= 16) score++;
  if(classes >= 3) score++;
  score = Math.min(4, Math.max(0, score - penalty));

  const labels = ['Muito fraca','Fraca','Ok','Forte','Excelente'];
  const charset = Math.min(95, (classes===1?26: classes===2?52: classes===3?62:95));
  return { score, label: labels[score], charset };
}
function estimateHashTime(len, iterations, charset){
  if(!len) return '';
  // estimativa besta de combinações: charset^len
  // assumindo 1e10 tentativas/seg (alta), só pra ordem de grandeza:
  const combos = BigInt(Math.max(1, Math.floor(Math.pow(charset, Math.min(20, len))))); // cap pra não explodir
  const perSec = 10n ** 10n; // 10 bilhões/s (otimista pro atacante)
  let secs = combos / perSec;
  // iterações PBKDF2 reduzem throughput efetivo drasticamente; fator aproximado:
  secs = secs * BigInt(Math.floor(iterations / 100000)); // ~proporcional
  return formatDuration(secs);
}
function formatDuration(bigSecs){
  const SEC = 1n, MIN=60n*SEC, H=60n*MIN, D=24n*H, Y=365n*D;
  if(bigSecs < 120n) return `${bigSecs} s`;
  if(bigSecs < 2n*H) return `${bigSecs/60n} min`;
  if(bigSecs < 2n*D) return `${bigSecs/3600n} h`;
  if(bigSecs < 2n*Y) return `${bigSecs/(3600n*24n)} d`;
  const yrs = bigSecs/(Y);
  return yrs > 1000000n ? `>1e6 anos` : `${yrs} anos`;
}

/* ------------ Wipe  ------------ */
function secureClearTextarea(el){
  try{
    const len = el.value.length;
    if(len){
      // sobre-escreve com lixo aleatório do mesmo tamanho 
      el.value = randomAscii(len);
    }
    el.value = '';
  }catch{}
}
function randomAscii(n){
  const b = crypto.getRandomValues(new Uint8Array(n));
  let s = '';
  for(let i=0;i<b.length;i++){
    // 32..126 ASCII
    s += String.fromCharCode(32 + (b[i] % 95));
  }
  zeroArray(b);
  return s;
}
function zeroArray(arr){ if(arr && arr.fill) arr.fill(0); }

async function aggressiveWipe(){
  // limpa textareas
  secureClearTextarea(inputEl);
  secureClearTextarea(outputEl);

  // cria buffers grandes temporários para tentar sobrescrever regiões de memória
  const junk = [
    new Uint8Array(1024*1024),
    new Uint8Array(1024*512),
    new Uint8Array(1024*256)
  ];
  junk.forEach(b => {
    crypto.getRandomValues(b);
    b.fill(0);
  });

  // força GC-friendly
  for(let i=0;i<junk.length;i++){ junk[i] = null; }
  // remove seleções da área de transferência não é possível limpar clipboard programaticamente sem permissão
}

/* ------------ Util ------------ */
function paddingFor(s){ return s.length % 4 === 2 ? '==' : s.length % 4 === 3 ? '=' : ''; }
function bytesToLatin1(bytes){
  let out = '';
  const CHUNK = 0x8000;
  for(let i=0; i<bytes.length; i+=CHUNK){
    out += String.fromCharCode.apply(null, bytes.subarray(i, i+CHUNK));
  }
  return out;
}
