'use strict';
// ===================== app.17.qr.js =====================
// v5.6.1 本地二维码编码器（纯 JS、零依赖、Byte 模式、版本 1–10、ECC L/M）。
// 仅用于“配对码”展示：完整双签能力卡含 ML-DSA 证明，体积不适合二维码。
// 导出口 window.TSGQR.encode(text, ecc) -> { size, modules(Uint8Array), version, ecc } | null
(function() {
  const GF_EXP = new Uint8Array(512), GF_LOG = new Uint8Array(256);
  (function() {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      GF_EXP[i] = x; GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
  })();
  function gfMul(a, b) { return (a && b) ? GF_EXP[GF_LOG[a] + GF_LOG[b]] : 0; }

  function rsGenerator(ecLen) {
    let poly = [1];
    for (let i = 0; i < ecLen; i++) {
      const next = new Array(poly.length + 1).fill(0);
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], GF_EXP[i]);
      }
      poly = next;
    }
    return poly;
  }
  function rsRemainder(data, ecLen) {
    const gen = rsGenerator(ecLen);
    const res = new Uint8Array(data.length + ecLen);
    res.set(data);
    for (let i = 0; i < data.length; i++) {
      const coef = res[i];
      if (coef === 0) continue;
      for (let j = 1; j < gen.length; j++) res[i + j] ^= gfMul(gen[j], coef);
    }
    return res.slice(data.length);
  }

  // [totalCodewordsPerBlock, ecCodewordsPerBlock, blockCount1, dataPerBlock1, blockCount2?, dataPerBlock2?]
  const RS = {
    L: {
      1: [26, 7, 1, 19], 2: [44, 10, 1, 34], 3: [70, 15, 1, 55], 4: [100, 20, 1, 80],
      5: [134, 26, 1, 108], 6: [86, 18, 2, 68], 7: [98, 20, 2, 78],
      8: [121, 24, 2, 97], 9: [146, 30, 2, 116], 10: [86, 18, 2, 68, 2, 69],
    },
    M: {
      1: [26, 10, 1, 16], 2: [44, 16, 1, 28], 3: [70, 26, 1, 44], 4: [50, 18, 2, 32],
      5: [67, 24, 2, 43], 6: [43, 16, 4, 27], 7: [49, 18, 4, 31],
      8: [60, 22, 2, 38, 2, 39], 9: [58, 22, 3, 36, 2, 37], 10: [69, 22, 4, 43, 1, 44],
    },
  };
  const ECC_BITS = { L: 1, M: 0, Q: 3, H: 2 };
  const ALIGN = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
    7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 49],
  };

  function spec(version, ecc) {
    const row = RS[ecc][version];
    const groups = [];
    groups.push({ count: row[2], data: row[3], ec: row[1] });
    if (row.length >= 6) groups.push({ count: row[4], data: row[5], ec: row[1] });
    let dataCodewords = 0;
    groups.forEach(function(g) { dataCodewords += g.count * g.data; });
    return { groups: groups, ecLen: row[1], dataCodewords: dataCodewords };
  }
  function capacityBytes(version, ecc) {
    const sp = spec(version, ecc);
    const countBits = version <= 9 ? 8 : 16;
    return Math.floor((sp.dataCodewords * 8 - 4 - countBits) / 8);
  }

  function utf8Bytes(text) {
    if (window.TextEncoder) return Array.from(new TextEncoder().encode(text));
    const out = [];
    const s = unescape(encodeURIComponent(text));
    for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i));
    return out;
  }

  function buildCodewords(bytes, version, ecc) {
    const sp = spec(version, ecc);
    const countBits = version <= 9 ? 8 : 16;
    const bits = [];
    function push(val, n) { for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1); }
    push(4, 4);
    push(bytes.length, countBits);
    bytes.forEach(function(b) { push(b, 8); });
    const capBits = sp.dataCodewords * 8;
    const term = Math.min(4, capBits - bits.length);
    for (let i = 0; i < term; i++) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);
    const data = [];
    for (let i = 0; i < bits.length; i += 8) {
      let b = 0;
      for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
      data.push(b);
    }
    const pads = [0xEC, 0x11];
    let pi = 0;
    while (data.length < sp.dataCodewords) data.push(pads[pi++ % 2]);

    const blocks = [];
    let offset = 0;
    sp.groups.forEach(function(g) {
      for (let k = 0; k < g.count; k++) {
        const d = Uint8Array.from(data.slice(offset, offset + g.data));
        offset += g.data;
        blocks.push({ data: d, ec: rsRemainder(d, sp.ecLen) });
      }
    });
    const out = [];
    let maxData = 0;
    blocks.forEach(function(b) { if (b.data.length > maxData) maxData = b.data.length; });
    for (let i = 0; i < maxData; i++) {
      blocks.forEach(function(b) { if (i < b.data.length) out.push(b.data[i]); });
    }
    for (let i = 0; i < sp.ecLen; i++) {
      blocks.forEach(function(b) { out.push(b.ec[i]); });
    }
    return out;
  }

  function maskBit(mask, x, y) {
    switch (mask) {
      case 0: return (x + y) % 2 === 0;
      case 1: return y % 2 === 0;
      case 2: return x % 3 === 0;
      case 3: return (x + y) % 3 === 0;
      case 4: return (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0;
      case 5: return ((x * y) % 2) + ((x * y) % 3) === 0;
      case 6: return (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
      default: return (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
    }
  }
  function bchFormat(data) {
    let rem = data;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    return ((data << 10) | rem) ^ 0x5412;
  }
  function bchVersion(v) {
    let rem = v;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1F25);
    return (v << 12) | rem;
  }

  function buildMatrix(codewords, version, ecc, mask) {
    const size = version * 4 + 17;
    const total = size * size;
    const mod = new Uint8Array(total);
    const fn = new Uint8Array(total);
    const idx = function(r, c) { return r * size + c; };
    function setFn(r, c, v) {
      if (r < 0 || c < 0 || r >= size || c >= size) return;
      mod[idx(r, c)] = v ? 1 : 0; fn[idx(r, c)] = 1;
    }
    function setRaw(r, c, v) {
      if (r < 0 || c < 0 || r >= size || c >= size) return;
      mod[idx(r, c)] = v ? 1 : 0;
    }
    // Finder + separator
    function finder(or, oc) {
      for (let dr = -1; dr <= 7; dr++) {
        for (let dc = -1; dc <= 7; dc++) {
          const rr = or + dr, cc = oc + dc;
          if (rr < 0 || cc < 0 || rr >= size || cc >= size) continue;
          const in7 = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
          const dark = in7 && (dr === 0 || dr === 6 || dc === 0 || dc === 6 ||
            (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
          setFn(rr, cc, dark);
        }
      }
    }
    finder(0, 0); finder(0, size - 7); finder(size - 7, 0);
    // Timing
    for (let i = 8; i < size - 8; i++) {
      if (fn[idx(6, i)] === 0) setFn(6, i, i % 2 === 0);
      if (fn[idx(i, 6)] === 0) setFn(i, 6, i % 2 === 0);
    }
    // Alignment
    const centers = ALIGN[version] || [];
    centers.forEach(function(r, ri) {
      centers.forEach(function(c, ci) {
        if ((ri === 0 && ci === 0) || (ri === 0 && ci === centers.length - 1) ||
            (ri === centers.length - 1 && ci === 0)) return;
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
            setFn(r + dr, c + dc, dark);
          }
        }
      });
    });
    // Dark module + reserve format areas
    setFn(size - 8, 8, true);
    for (let c = 0; c <= 8; c++) { if (!fn[idx(8, c)]) setFn(8, c, false); }
    for (let r = 0; r <= 8; r++) { if (!fn[idx(r, 8)]) setFn(r, 8, false); }
    for (let c = size - 8; c < size; c++) setFn(8, c, false);
    for (let r = size - 7; r < size; r++) setFn(r, 8, false);
    // Version information (v7+)
    if (version >= 7) {
      const vb = bchVersion(version);
      for (let i = 0; i < 18; i++) {
        const bit = ((vb >>> i) & 1) === 1;
        const a = size - 11 + (i % 3), b = Math.floor(i / 3);
        setFn(b, a, bit);
        setFn(a, b, bit);
      }
    }
    // Data placement
    const bits = [];
    for (let i = 0; i < codewords.length; i++) {
      for (let b = 7; b >= 0; b--) bits.push((codewords[i] >>> b) & 1);
    }
    let bi = 0;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let vert = 0; vert < size; vert++) {
        for (let j = 0; j < 2; j++) {
          const x = right - j;
          const upward = ((right + 1) & 2) === 0;
          const y = upward ? size - 1 - vert : vert;
          if (!fn[idx(y, x)]) {
            let bit = bi < bits.length ? bits[bi++] : 0;
            if (maskBit(mask, x, y)) bit ^= 1;
            mod[idx(y, x)] = bit;
          }
        }
      }
    }
    // Format info for chosen mask/ECC
    const fmt = bchFormat((ECC_BITS[ecc] << 3) | mask);
    function fbit(i) { return ((fmt >>> i) & 1) === 1; }
    for (let i = 0; i <= 5; i++) setRaw(i, 8, fbit(i));
    setRaw(7, 8, fbit(6));
    setRaw(8, 8, fbit(7));
    setRaw(8, 7, fbit(8));
    for (let i = 9; i < 15; i++) setRaw(8, 14 - i, fbit(i));
    for (let i = 0; i < 8; i++) setRaw(8, size - 1 - i, fbit(i));
    for (let i = 8; i < 15; i++) setRaw(size - 15 + i, 8, fbit(i));
    return { size: size, modules: mod };
  }

  function penalty(mod, size) {
    let score = 0;
    const get = function(r, c) { return mod[r * size + c]; };
    // Rule 1: runs >= 5
    for (let r = 0; r < size; r++) {
      let run = 1;
      for (let c = 1; c < size; c++) {
        if (get(r, c) === get(r, c - 1)) {
          run++;
          if (run === 5) score += 3;
          else if (run > 5) score += 1;
        } else run = 1;
      }
    }
    for (let c = 0; c < size; c++) {
      let run = 1;
      for (let r = 1; r < size; r++) {
        if (get(r, c) === get(r - 1, c)) {
          run++;
          if (run === 5) score += 3;
          else if (run > 5) score += 1;
        } else run = 1;
      }
    }
    // Rule 2: 2x2 blocks
    for (let r = 0; r < size - 1; r++) {
      for (let c = 0; c < size - 1; c++) {
        const v = get(r, c);
        if (v === get(r, c + 1) && v === get(r + 1, c) && v === get(r + 1, c + 1)) score += 3;
      }
    }
    // Rule 3: finder-like patterns
    const p1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
    const p2 = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1];
    function match(arr, start, pat) {
      for (let k = 0; k < pat.length; k++) if (arr[start + k] !== pat[k]) return false;
      return true;
    }
    for (let r = 0; r < size; r++) {
      const row = [];
      for (let c = 0; c < size; c++) row.push(get(r, c));
      for (let c = 0; c + 10 < size; c++) {
        if (match(row, c, p1) || match(row, c, p2)) score += 40;
      }
    }
    for (let c = 0; c < size; c++) {
      const col = [];
      for (let r = 0; r < size; r++) col.push(get(r, c));
      for (let r = 0; r + 10 < size; r++) {
        if (match(col, r, p1) || match(col, r, p2)) score += 40;
      }
    }
    // Rule 4: dark ratio
    let dark = 0;
    for (let i = 0; i < size * size; i++) dark += mod[i];
    const pct = dark * 100 / (size * size);
    score += Math.floor(Math.abs(pct - 50) / 5) * 10;
    return score;
  }

  function encode(text, eccPref) {
    const bytes = utf8Bytes(String(text));
    let ecc = eccPref || 'M';
    if (ecc !== 'M' && ecc !== 'L') ecc = 'M';
    let version = 0;
    for (let v = 1; v <= 10; v++) {
      if (bytes.length <= capacityBytes(v, ecc)) { version = v; break; }
    }
    if (!version && ecc === 'M') {
      ecc = 'L';
      for (let v = 1; v <= 10; v++) {
        if (bytes.length <= capacityBytes(v, ecc)) { version = v; break; }
      }
    }
    if (!version) return null;
    const codewords = buildCodewords(bytes, version, ecc);
    let best = null, bestScore = Infinity, bestMask = 0;
    for (let m = 0; m < 8; m++) {
      const mat = buildMatrix(codewords, version, ecc, m);
      const sc = penalty(mat.modules, mat.size);
      if (sc < bestScore) { bestScore = sc; best = mat; bestMask = m; }
    }
    if (!best) return null;
    return { size: best.size, modules: best.modules, version: version, ecc: ecc, mask: bestMask };
  }

  window.TSGQR = { encode: encode, capacityBytes: capacityBytes };
})();