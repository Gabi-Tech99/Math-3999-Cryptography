// ---------- Math helpers ----------

// Remainder that is never negative, so mod(-3, 26) = 23.
function mod(a, m) {
  return ((a % m) + m) % m;
}

// The number x with a * x = 1 (mod 26). Returns null if there isn't one.
// Example: modInverse(5) = 21, because 5 * 21 = 105 = 4 * 26 + 1.
function modInverse(a) {
  a = mod(a, 26);
  for (let x = 1; x < 26; x++) {
    if ((a * x) % 26 === 1) {
      return x;
    }
  }
  return null;
}

// ---------- Caesar cipher: c = (x + n) mod 26 ----------

// Shift one character by n places.
function shiftChar(ch, n) {
  const code = ch.charCodeAt(0);
  if (code >= 65 && code <= 90) {          // A-Z
    return String.fromCharCode(65 + mod(code - 65 + n, 26));
  }
  if (code >= 97 && code <= 122) {         // a-z
    return String.fromCharCode(97 + mod(code - 97 + n, 26));
  }
  return ch;                               // not a letter
}

function caesarEncrypt(message, n) {
  return message.split("").map(ch => shiftChar(ch, n)).join("");
}

// Decrypting is encrypting with the opposite shift.
function caesarDecrypt(message, n) {
  return caesarEncrypt(message, -n);
}

// Try every possible shift (the book's method for breaking a shift cipher, p. 58).
function tryAllShifts(message) {
  const results = [];
  for (let n = 1; n <= 25; n++) {
    results.push("shift " + n + ": " + caesarDecrypt(message, n));
  }
  return results;
}

// ---------- Affine cipher: c = (a*x + b) mod 26 ----------

// Encrypt one character.
function affineEncryptChar(ch, a, b) {
  const code = ch.charCodeAt(0);
  if (code >= 65 && code <= 90) {          // A-Z
    return String.fromCharCode(65 + mod(a * (code - 65) + b, 26));
  }
  if (code >= 97 && code <= 122) {         // a-z
    return String.fromCharCode(97 + mod(a * (code - 97) + b, 26));
  }
  return ch;
}

// Decrypt one character: x = aInverse * (c - b) mod 26.
function affineDecryptChar(ch, aInverse, b) {
  const code = ch.charCodeAt(0);
  if (code >= 65 && code <= 90) {
    return String.fromCharCode(65 + mod(aInverse * (code - 65 - b), 26));
  }
  if (code >= 97 && code <= 122) {
    return String.fromCharCode(97 + mod(aInverse * (code - 97 - b), 26));
  }
  return ch;
}

function affineEncrypt(message, a, b) {
  return message.split("").map(ch => affineEncryptChar(ch, a, b)).join("");
}

// a must share no factor with 26, otherwise aInverse doesn't exist.
function affineDecrypt(message, a, b) {
  const aInverse = modInverse(a);
  return message.split("").map(ch => affineDecryptChar(ch, aInverse, b)).join("");
}

// ---------- Hill cipher: C = K * P mod 26 (the linear algebra one) ----------

// K is a 2x2 matrix, like [[3, 3], [2, 5]].

// Determinant of [[a, b], [c, d]] is ad - bc.
function determinant(K) {
  return K[0][0] * K[1][1] - K[0][1] * K[1][0];
}

// Inverse mod 26:  K^-1 = (det K)^-1 * [[d, -b], [-c, a]]  mod 26.
// Returns null when det K shares a factor with 26, because then there is no inverse.
function inverseMatrix(K) {
  const detInverse = modInverse(determinant(K));
  if (detInverse === null) {
    return null;
  }
  return [
    [mod(K[1][1] * detInverse, 26), mod(-K[0][1] * detInverse, 26)],
    [mod(-K[1][0] * detInverse, 26), mod(K[0][0] * detInverse, 26)],
  ];
}

// The matrix K times a pair of numbers v.
function multiply(K, v) {
  return [
    K[0][0] * v[0] + K[0][1] * v[1],
    K[1][0] * v[0] + K[1][1] * v[1],
  ];
}

// Keep only the letters (as capitals), and add an X if there's an odd number of them.
function hillLetters(message) {
  let letters = message.toUpperCase().replace(/[^A-Z]/g, "");
  if (letters.length % 2 !== 0) {
    letters += "X";
  }
  return letters;
}

// Take the letters two at a time, multiply each pair by K, and turn the numbers back into letters.
function hillEncrypt(message, K) {
  const letters = hillLetters(message);
  let result = "";
  for (let i = 0; i < letters.length; i += 2) {
    const pair = [letters.charCodeAt(i) - 65, letters.charCodeAt(i + 1) - 65];
    const encrypted = multiply(K, pair);
    result += String.fromCharCode(65 + mod(encrypted[0], 26));
    result += String.fromCharCode(65 + mod(encrypted[1], 26));
  }
  return result;
}

// Decrypting is encrypting with the inverse matrix.
function hillDecrypt(message, K) {
  const KInverse = inverseMatrix(K);
  if (KInverse === null) {
    return null;
  }
  return hillEncrypt(message, KInverse);
}

// ---------- Vigenère cipher: c = (x + k) mod 26, where k changes every letter ----------
// Each letter of the keyword is a Caesar shift (A = 0, B = 1, ...).
// The keyword repeats along the message. Spaces and punctuation don't use up key letters.

function isLetter(ch) {
  const code = ch.charCodeAt(0);
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

// Keep only the letters of the keyword, as capitals: "le mon!" -> "LEMON".
function cleanKeyword(keyword) {
  return keyword.toUpperCase().replace(/[^A-Z]/g, "");
}

// direction is +1 to encrypt and -1 to decrypt.
function vigenere(message, keyword, direction) {
  const key = cleanKeyword(keyword);
  let result = "";
  let j = 0;                                   // which key letter we're on
  for (const ch of message) {
    if (isLetter(ch)) {
      const shift = key.charCodeAt(j % key.length) - 65;
      result += shiftChar(ch, direction * shift);   // reuse the Caesar shift!
      j++;
    } else {
      result += ch;
    }
  }
  return result;
}

function vigenereEncrypt(message, keyword) {
  return vigenere(message, keyword, 1);
}

function vigenereDecrypt(message, keyword) {
  return vigenere(message, keyword, -1);
}

// ---------- Feistel block cipher (3 rounds, 16-bit blocks) ----------
// Works on bytes instead of letters, like modern ciphers do.
// Each block is 2 bytes: a left half L and a right half R.
// One round:   new L = R
//              new R = L XOR F(R, roundKey)
// Decrypting runs the rounds backwards with the keys in reverse order.

// S-box from the PRESENT cipher: swaps each 4-bit number (0-15) for another.
const SBOX = [12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2];

// Put both halves (nibbles) of a byte through the S-box.
function substitute(byte) {
  const high = byte >> 4;          // first 4 bits
  const low = byte & 15;           // last 4 bits
  return (SBOX[high] << 4) | SBOX[low];
}

// Rotate the 8 bits one place to the left: 10000001 -> 00000011.
function rotateLeft(byte) {
  return ((byte << 1) | (byte >> 7)) & 255;
}

// The round function F: XOR with the key, S-box, then rotate.
function roundFunction(half, key) {
  return rotateLeft(substitute(half ^ key));
}

function feistelEncryptBlock(left, right, keys) {
  for (let i = 0; i < 3; i++) {
    const newLeft = right;
    const newRight = left ^ roundFunction(right, keys[i]);
    left = newLeft;
    right = newRight;
  }
  return [left, right];
}

function feistelDecryptBlock(left, right, keys) {
  for (let i = 2; i >= 0; i--) {
    const oldRight = left;
    const oldLeft = right ^ roundFunction(left, keys[i]);
    left = oldLeft;
    right = oldRight;
  }
  return [left, right];
}

// A byte as 2 hex digits: 255 -> "FF".
function toHex(byte) {
  return byte.toString(16).toUpperCase().padStart(2, "0");
}

// Text -> bytes -> encrypted blocks -> hex like "B820 3447".
function feistelEncrypt(message, keys) {
  // TextEncoder turns the text into a list of bytes (numbers 0-255).
  const bytes = Array.from(new TextEncoder().encode(message));
  if (bytes.length % 2 !== 0) bytes.push(0);          // pad to a full block
  const blocks = [];
  for (let i = 0; i < bytes.length; i += 2) {
    const block = feistelEncryptBlock(bytes[i], bytes[i + 1], keys);
    blocks.push(toHex(block[0]) + toHex(block[1]));
  }
  return blocks.join(" ");
}

// Hex -> bytes -> decrypted blocks -> text. Returns null if the hex isn't whole blocks.
function feistelDecrypt(hexText, keys) {
  const hex = hexText.replace(/[^0-9a-fA-F]/g, "");
  if (hex.length % 4 !== 0) return null;
  const bytes = [];
  for (let i = 0; i < hex.length; i += 4) {
    const left = parseInt(hex.slice(i, i + 2), 16);
    const right = parseInt(hex.slice(i + 2, i + 4), 16);
    const block = feistelDecryptBlock(left, right, keys);
    bytes.push(block[0]);
    bytes.push(block[1]);
  }
  while (bytes.length > 0 && bytes[bytes.length - 1] === 0) bytes.pop();   // remove padding
  // TextDecoder turns the bytes back into text.
  return new TextDecoder().decode(new Uint8Array(bytes));
}

// =====================================================================
// PART 2: THE PAGE
//   1. Clicking a tab runs openCipher(), which shows that cipher's keys.
//   2. Typing a message or changing a key runs update().
//   3. update() calls runCaesar, runVigenere, runAffine, runHill or runFeistel.
//   4. Each run function: reads the key, encrypts or decrypts, fills in the math.
// =====================================================================

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

// The few things the page needs to remember.
let currentCipher = "caesar";   // which tab is open
let mode = "encrypt";           // "encrypt" or "decrypt"
let showAllShifts = false;      // is the "Try all shifts" list open?
let lastResult = "";            // the last result, for Flip it back

// The example message each tab starts with.
const EXAMPLES = {
  caesar: "Meet me at the library at noon.",
  vig: "Attack at dawn",
  affine: "Affine ciphers are linear maps.",
  hill: "Help is on the way",
  feistel: "Hi Professor!",
};

// The "How it works" text for each tab.
const EXPLANATIONS = {
  caesar: `<p>Every letter moves n places down the alphabet, wrapping from Z back to A. There are only 25 useful keys, so "Try all shifts" breaks it right away.</p>
<p class="f">Encrypt: c = (x + n) mod 26<br>Decrypt: x = (c − n) mod 26</p>`,
  vig: `<p>Like Caesar, but the shift changes with every letter. Each letter of the keyword is a shift (A = 0, B = 1, …), and the keyword repeats along the message.</p>
<p class="f">Encrypt: cᵢ = (xᵢ + kᵢ) mod 26<br>Decrypt: xᵢ = (cᵢ − kᵢ) mod 26</p>`,
  affine: `<p>Multiply each letter's number by a, then add b. a can't share a factor with 26, or two letters would turn into the same one and you couldn't decrypt.</p>
<p class="f">Encrypt: c = (a·x + b) mod 26<br>Decrypt: x = a⁻¹·(c − b) mod 26</p>`,
  hill: `<p>Split the letters into pairs, write each pair as a vector, and multiply it by the key matrix K. To decrypt, multiply by the inverse matrix K⁻¹.</p>
<p class="f">Encrypt: C = K · P mod 26<br>Decrypt: P = K⁻¹ · C mod 26</p>`,
  feistel: `<p>Each block of 2 bytes is split into a left and right half. In each round, the right half is mixed with a round key and combined with the left half, then the halves swap. Decrypting runs the 3 rounds backwards.</p>
<p class="f">new L = R<br>new R = L ⊕ F(R, K)</p>`,
};

// ---------- Small helpers ----------

// Find something on the page by its id, e.g. byId("message").
function byId(id) {
  return document.getElementById(id);
}

// Read a whole number from a box on the page. Empty counts as 0.
function readNumber(id) {
  const value = parseInt(byId(id).value, 10);
  if (isNaN(value)) {
    return 0;
  }
  return value;
}

// Read a Feistel round key and keep it between 0 and 255.
function readByte(id) {
  let value = readNumber(id);
  if (value < 0) value = 0;
  if (value > 255) value = 255;
  return value;
}

// A random whole number from 0 up to (but not including) max.
function randomNumber(max) {
  return Math.floor(Math.random() * max);
}

// Make typed text safe to put on the page (so "<b>" shows up as text).
function escapeHTML(text) {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

// Just the letters of a message, as capitals: "Hi, you!" -> "HIYOU".
function onlyLetters(message) {
  return message.toUpperCase().replace(/[^A-Z]/g, "");
}

// ---------- Showing things on the page ----------

// Fill in the "Worked steps" list.
// Each step has a "work" part and an "answer" part (the answer is highlighted).
function showSteps(title, steps) {
  byId("stepsTitle").textContent = title;
  if (steps.length === 0) {
    byId("stepList").innerHTML = "<li>No letters yet.</li>";
    return;
  }
  let html = "";
  for (const step of steps) {
    html += `<li>${step.work} <em>${step.answer}</em></li>`;
  }
  byId("stepList").innerHTML = html;
}

// A row of little boxes: top text and bottom text in each one.
// Used for the alphabet, the Vigenère keyword and the Feistel S-box.
function showStrip(label, tops, bottoms, highlighted) {
  let cells = "";
  for (let i = 0; i < tops.length; i++) {
    let cellClass = "cell";
    if (highlighted[i]) {
      cellClass = "cell on";
    }
    cells += `<div class="${cellClass}"><b>${tops[i]}</b><i>${bottoms[i]}</i></div>`;
  }
  byId("strip").innerHTML =
    `<span class="lab">${label}</span><div class="scroll"><div class="strip">${cells}</div></div>`;
}

// The alphabet strip for Caesar and Affine.
// changeLetter is a function that turns one letter into its result.
function showAlphabet(changeLetter, message) {
  const inMessage = message.toUpperCase();
  const tops = [];
  const bottoms = [];
  const highlighted = [];
  for (const letter of ALPHABET) {
    tops.push(letter);
    bottoms.push(changeLetter(letter));
    highlighted.push(inMessage.includes(letter));   // colour letters from the message
  }
  showStrip("Alphabet: top row is the input letter, bottom row is what it becomes. Letters in your message are coloured.",
    tops, bottoms, highlighted);
}

// A matrix drawn with brackets, for the Hill math.
function matrixHTML(M) {
  let cells = "";
  for (const row of M) {
    for (const value of row) {
      cells += `<span>${value}</span>`;
    }
  }
  return `<div class="mat" style="grid-template-columns:repeat(${M[0].length},auto)">${cells}</div>`;
}

// A column of numbers (a vector). If label is given (like "HE"), it's written underneath.
function vectorHTML(v, label) {
  let cells = "";
  for (const value of v) {
    cells += `<span>${value}</span>`;
  }
  let labelHTML = "";
  if (label) {
    labelHTML = `<span class="veclabel">${label}</span>`;
  }
  return `<div class="vec"><div class="mat">${cells}</div>${labelHTML}</div>`;
}

// ---------- One "run" function per cipher ----------
// Each one reads its key, encrypts or decrypts, fills in the math,
// and returns the result text.

function runCaesar(message) {
  // a) Read the key
  const n = mod(readNumber("caesarShift"), 26);
  let shift = n;                 // encrypting moves forwards...
  let sign = "+";
  if (mode === "decrypt") {
    shift = -n;                  // ...decrypting moves backwards
    sign = "−";
  }

  // b) Encrypt or decrypt
  let result;
  if (mode === "encrypt") {
    result = caesarEncrypt(message, n);
  } else {
    result = caesarDecrypt(message, n);
  }

  // c) Alphabet strip, "Try all shifts" list and worked steps
  showAlphabet(function (letter) { return shiftChar(letter, shift); }, message);

  if (showAllShifts) {
    let lines = "";
    for (const line of tryAllShifts(message)) {
      lines += `<li>${escapeHTML(line)}</li>`;
    }
    byId("allShifts").innerHTML = `<span class="lab">Every possible shift of your message:</span><ul class="shifts">${lines}</ul>`;
  }

  const steps = [];
  for (const letter of onlyLetters(message).slice(0, 3)) {
    const x = ALPHABET.indexOf(letter);
    const y = mod(x + shift, 26);
    steps.push({ work: `${letter} = ${x} → (${x} ${sign} ${n}) mod 26 = ${y} →`, answer: ALPHABET[y] });
  }
  showSteps(`Worked steps, n = ${n}`, steps);

  return result;
}

function runVigenere(message) {
  // a) Read the key
  const key = cleanKeyword(byId("vigKeyword").value);
  if (key === "") {
    byId("errorText").textContent = "The keyword needs at least one letter.";
    showSteps("Worked steps", []);
    return "";
  }
  let sign = "+";
  if (mode === "decrypt") sign = "−";

  // b) Encrypt or decrypt
  let result;
  if (mode === "encrypt") {
    result = vigenereEncrypt(message, key);
  } else {
    result = vigenereDecrypt(message, key);
  }

  // c) Keyword strip and worked steps
  const tops = [];
  const bottoms = [];
  const highlighted = [];
  for (const letter of key) {
    tops.push(letter);
    bottoms.push(sign + ALPHABET.indexOf(letter));   // how far this key letter shifts
    highlighted.push(true);
  }
  showStrip("The keyword repeats along the message. Each key letter is a shift.", tops, bottoms, highlighted);

  const steps = [];
  const letters = onlyLetters(message).slice(0, 3);
  for (let i = 0; i < letters.length; i++) {
    const letter = letters[i];
    const keyLetter = key[i % key.length];       // the keyword repeats
    const x = ALPHABET.indexOf(letter);
    const k = ALPHABET.indexOf(keyLetter);
    let raw = x + k;
    if (mode === "decrypt") raw = x - k;
    const y = mod(raw, 26);
    steps.push({ work: `${letter} (${x}) ${sign} ${keyLetter} (${k}) = ${raw} mod 26 = ${y} →`, answer: ALPHABET[y] });
  }
  showSteps(`Worked steps, keyword ${key}`, steps);

  return result;
}

function runAffine(message) {
  // a) Read the keys
  const a = readNumber("affineA");
  const b = mod(readNumber("affineB"), 26);
  const aInverse = modInverse(a);

  // b) Encrypt or decrypt
  let result;
  if (mode === "encrypt") {
    result = affineEncrypt(message, a, b);
  } else {
    result = affineDecrypt(message, a, b);
  }

  // c) Alphabet strip and worked steps
  showAlphabet(function (letter) {
    if (mode === "encrypt") {
      return affineEncryptChar(letter, a, b);
    }
    return affineDecryptChar(letter, aInverse, b);
  }, message);

  const steps = [];
  for (const letter of onlyLetters(message).slice(0, 3)) {
    const x = ALPHABET.indexOf(letter);
    if (mode === "encrypt") {
      const raw = a * x + b;
      steps.push({ work: `${letter} = ${x} → (${a}·${x} + ${b}) mod 26 = ${raw} mod 26 = ${mod(raw, 26)} →`, answer: ALPHABET[mod(raw, 26)] });
    } else {
      const raw = aInverse * (x - b);
      steps.push({ work: `${letter} = ${x} → ${aInverse}·(${x} − ${b}) mod 26 = ${raw} mod 26 = ${mod(raw, 26)} →`, answer: ALPHABET[mod(raw, 26)] });
    }
  }
  if (mode === "encrypt") {
    showSteps(`Worked steps, a = ${a}, b = ${b}`, steps);
  } else {
    showSteps(`Worked steps, a⁻¹ = ${aInverse}, b = ${b}`, steps);
  }

  return result;
}

function runHill(message) {
  // a) Read the key matrix and check that it can be undone
  const K = [
    [readNumber("k00"), readNumber("k01")],
    [readNumber("k10"), readNumber("k11")],
  ];
  const det = determinant(K);
  const KInverse = inverseMatrix(K);       // null if there is no inverse

  const check = byId("keyCheck");
  if (KInverse === null) {
    check.textContent = `Can't be undone, det = ${det}`;
    check.className = "chip bad";
    byId("errorText").textContent = "This key has no inverse mod 26, so a message could never be decrypted. Pick a key whose determinant is odd and not a multiple of 13, or press Random key.";
  } else {
    check.textContent = `Good key, det = ${det}`;
    check.className = "chip ok";
  }

  // Encrypting multiplies by K, decrypting multiplies by K⁻¹.
  let matrix = K;
  let matrixName = "K";
  if (mode === "decrypt") {
    matrix = KInverse;
    matrixName = "K⁻¹";
  }
  if (matrix === null) {
    showSteps("Worked steps", []);
    return "";
  }

  // b) Encrypt or decrypt
  let result;
  if (mode === "encrypt") {
    result = hillEncrypt(message, K);
  } else {
    result = hillDecrypt(message, K);
  }

  // c) Worked steps for the first 2 pairs, and the matrix picture for the first pair
  const letters = hillLetters(message);
  const steps = [];
  for (let i = 0; i < letters.length && i < 4; i += 2) {
    const pair = letters.slice(i, i + 2);
    const vector = [ALPHABET.indexOf(pair[0]), ALPHABET.indexOf(pair[1])];
    const product = multiply(matrix, vector);
    const reduced = [mod(product[0], 26), mod(product[1], 26)];
    const answer = ALPHABET[reduced[0]] + ALPHABET[reduced[1]];
    steps.push({ work: `${pair} → [${vector[0]}, ${vector[1]}] → multiply → [${product[0]}, ${product[1]}] → mod 26 → [${reduced[0]}, ${reduced[1]}] →`, answer: answer });

    if (i === 0) {
      byId("matrixMath").innerHTML =
        `<h3>First pair: ${matrixName} × letters (mod 26)</h3>` +
        `<div class="eq">${matrixHTML(matrix)}<span class="op">×</span>${vectorHTML(vector, pair)}` +
        `<span class="op">=</span>${vectorHTML(product, "")}<span class="op">≡</span>${vectorHTML(reduced, answer)}</div>`;
    }
  }
  showSteps(`Worked steps, ${matrixName} × each pair`, steps);

  return result;
}

function runFeistel(message) {
  // a) Read the three round keys
  const keys = [readByte("round1"), readByte("round2"), readByte("round3")];

  // b) Encrypt or decrypt
  let result = "";
  if (mode === "encrypt") {
    result = feistelEncrypt(message, keys);
  } else {
    const text = feistelDecrypt(message, keys);
    if (text === null) {
      byId("errorText").textContent = "To decrypt, paste hexadecimal ciphertext with 4 digits per block, like B820 3447.";
    } else {
      result = text;
    }
  }

  // c) S-box strip
  const tops = [];
  const bottoms = [];
  const highlighted = [];
  for (let i = 0; i < 16; i++) {
    tops.push(i.toString(16).toUpperCase());          // 0-15 written in hex: 0-9, A-F
    bottoms.push(SBOX[i].toString(16).toUpperCase());
    highlighted.push(false);
  }
  showStrip("S-box: each 4-bit input (top, in hex) is swapped for the output below it.", tops, bottoms, highlighted);

  // Worked steps: every round of the first block
  let left;
  let right;
  if (mode === "encrypt") {
    const bytes = Array.from(new TextEncoder().encode(message));
    if (bytes.length === 0) {
      showSteps("Worked steps", []);
      return result;
    }
    left = bytes[0];
    right = 0;
    if (bytes.length > 1) right = bytes[1];
  } else {
    const hex = message.replace(/[^0-9a-fA-F]/g, "");
    if (hex.length < 4) {
      showSteps("Worked steps", []);
      return result;
    }
    left = parseInt(hex.slice(0, 2), 16);
    right = parseInt(hex.slice(2, 4), 16);
  }

  const steps = [];
  steps.push({ work: "Split the first block into L and R:", answer: `L = ${toHex(left)}, R = ${toHex(right)}` });
  if (mode === "encrypt") {
    for (let i = 0; i < 3; i++) {
      const f = roundFunction(right, keys[i]);
      const newLeft = right;
      const newRight = left ^ f;
      steps.push({ work: `Round ${i + 1}: F(R, K${i + 1}) = ${toHex(f)}. New L = ${toHex(newLeft)}, new R = ${toHex(left)} XOR ${toHex(f)} =`, answer: toHex(newRight) });
      left = newLeft;
      right = newRight;
    }
  } else {
    for (let i = 2; i >= 0; i--) {
      const f = roundFunction(left, keys[i]);
      const oldRight = left;
      const oldLeft = right ^ f;
      steps.push({ work: `Undo round ${i + 1}: F(L, K${i + 1}) = ${toHex(f)}. Old R = ${toHex(oldRight)}, old L = ${toHex(right)} XOR ${toHex(f)} =`, answer: toHex(oldLeft) });
      left = oldLeft;
      right = oldRight;
    }
  }
  steps.push({ work: "Output block:", answer: toHex(left) + toHex(right) });
  showSteps("Worked steps, first block", steps);

  return result;
}

// ---------- The main update ----------
// Runs every time something changes.

function update() {
  const message = byId("message").value;

  // Labels and the Encrypt / Decrypt buttons
  if (mode === "encrypt") {
    byId("messageLabel").textContent = "Plaintext";
    byId("resultLabel").textContent = "Ciphertext";
  } else {
    byId("messageLabel").textContent = "Ciphertext";
    byId("resultLabel").textContent = "Plaintext";
  }
  byId("encryptButton").setAttribute("aria-pressed", mode === "encrypt");
  byId("decryptButton").setAttribute("aria-pressed", mode === "decrypt");

  // Clear what was shown last time
  byId("errorText").textContent = "";
  byId("strip").innerHTML = "";
  byId("allShifts").innerHTML = "";
  byId("matrixMath").innerHTML = "";

  // Run the open cipher
  let result = "";
  if (currentCipher === "caesar") {
    result = runCaesar(message);
  } else if (currentCipher === "vig") {
    result = runVigenere(message);
  } else if (currentCipher === "affine") {
    result = runAffine(message);
  } else if (currentCipher === "hill") {
    result = runHill(message);
  } else if (currentCipher === "feistel") {
    result = runFeistel(message);
  }

  // Show the result
  lastResult = result;
  byId("result").textContent = result;
}

// Switch to another tab.
function openCipher(cipher) {
  currentCipher = cipher;

  // Mark the right tab as selected, and use its name as the card title
  for (const tab of document.querySelectorAll(".tab")) {
    tab.setAttribute("aria-selected", tab.dataset.c === cipher);
    if (tab.dataset.c === cipher) {
      byId("cipherTitle").textContent = tab.textContent + " cipher";
    }
  }

  // Show only this cipher's key controls
  for (const keyset of document.querySelectorAll(".keyset")) {
    if (keyset.id === "keys-" + cipher) {
      keyset.classList.add("show");
    } else {
      keyset.classList.remove("show");
    }
  }

  // Title, explanation and example message
  byId("explanation").innerHTML = EXPLANATIONS[cipher];
  byId("message").value = EXAMPLES[cipher];
  mode = "encrypt";
  update();
}

// ---------- Buttons and typing ----------

// The cipher tabs
for (const tab of document.querySelectorAll(".tab")) {
  tab.addEventListener("click", function () {
    openCipher(tab.dataset.c);
  });
}

// Encrypt / Decrypt
function setMode(newMode) {
  mode = newMode;
  update();
}
byId("encryptButton").addEventListener("click", function () { setMode("encrypt"); });
byId("decryptButton").addEventListener("click", function () { setMode("decrypt"); });

// Typing a message, or changing any key box, updates everything
byId("message").addEventListener("input", update);
for (const box of document.querySelectorAll(".keys input, .keys select")) {
  box.addEventListener("input", update);
}

// Caesar: show or hide every possible shift
byId("allShiftsButton").addEventListener("click", function () {
  showAllShifts = !showAllShifts;
  if (showAllShifts) {
    byId("allShiftsButton").textContent = "Hide all shifts";
  } else {
    byId("allShiftsButton").textContent = "Try all shifts";
  }
  update();
});

// Hill: put a matrix into the four key boxes
function setHillKey(K) {
  byId("k00").value = K[0][0];
  byId("k01").value = K[0][1];
  byId("k10").value = K[1][0];
  byId("k11").value = K[1][1];
  update();
}

// Hill: pick random numbers until the matrix has an inverse mod 26
byId("randomKeyButton").addEventListener("click", function () {
  let K;
  do {
    K = [[randomNumber(26), randomNumber(26)], [randomNumber(26), randomNumber(26)]];
  } while (inverseMatrix(K) === null);
  setHillKey(K);
});

// Hill: back to the starting key
byId("resetKeyButton").addEventListener("click", function () {
  setHillKey([[3, 3], [2, 5]]);
});

// Feistel: three random round keys
byId("randomRoundKeysButton").addEventListener("click", function () {
  byId("round1").value = randomNumber(256);
  byId("round2").value = randomNumber(256);
  byId("round3").value = randomNumber(256);
  update();
});

// Flip it back: put the result in the message box and switch modes
byId("flipButton").addEventListener("click", function () {
  if (lastResult === "") return;
  byId("message").value = lastResult;
  if (mode === "encrypt") {
    mode = "decrypt";
  } else {
    mode = "encrypt";
  }
  update();
});

// Start on the Caesar tab.
openCipher("caesar");