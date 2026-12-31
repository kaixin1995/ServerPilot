/* Minimal ISO/IEC 18004 QR Code SVG Generator (Byte Mode, ECC Level M, Versions 1–10) — Zero external dependencies */
window.ZeroGateQR = (() => {
  // Version specs for ECC Level M: [totalCodewords, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data, alignCenters]
  const SPECS = {
    1:  [26,  10, 1, 16, 0, 0,  []],
    2:  [44,  16, 1, 28, 0, 0,  [6, 18]],
    3:  [70,  26, 1, 44, 0, 0,  [6, 22]],
    4:  [100, 18, 2, 32, 0, 0,  [6, 26]],
    5:  [134, 24, 2, 43, 0, 0,  [6, 30]],
    6:  [172, 16, 4, 27, 0, 0,  [6, 34]],
    7:  [196, 18, 4, 31, 0, 0,  [6, 22, 38]],
    8:  [242, 22, 2, 38, 2, 39, [6, 24, 42]],
    9:  [292, 22, 3, 36, 2, 37, [6, 26, 46]],
    10: [346, 26, 4, 43, 1, 44, [6, 28, 50]]
  };

  // GF(256) with primitive polynomial 0x11D
  const EXP = new Uint8Array(512);
  const LOG = new Uint8Array(256);
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];

  function gfMul(a, b) {
    return (a === 0 || b === 0) ? 0 : EXP[LOG[a] + LOG[b]];
  }

  function rsGenerator(deg) {
    let poly = [1];
    for (let i = 0; i < deg; i++) {
      const next = new Array(poly.length + 1).fill(0);
      const factor = EXP[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], factor);
      }
      poly = next;
    }
    return poly;
  }

  function rsRemainder(data, ecLen) {
    const gen = rsGenerator(ecLen);
    const rem = new Uint8Array(ecLen);
    for (let i = 0; i < data.length; i++) {
      const factor = data[i] ^ rem[0];
      for (let j = 0; j < ecLen - 1; j++) rem[j] = rem[j + 1];
      rem[ecLen - 1] = 0;
      if (factor !== 0) {
        for (let j = 0; j < ecLen; j++) rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
    return rem;
  }

  function pickVersion(byteLen) {
    for (let v = 1; v <= 10; v++) {
      const sp = SPECS[v];
      const dataCap = sp[2] * sp[3] + sp[4] * sp[5];
      const headerBits = v <= 9 ? 4 + 8 : 4 + 16;
      if (Math.ceil((headerBits + byteLen * 8) / 8) <= dataCap) return v;
    }
    throw new Error('QR payload too long');
  }

  function buildCodewords(bytes, version) {
    const sp = SPECS[version];
    const ecLen = sp[1], g1B = sp[2], g1D = sp[3], g2B = sp[4], g2D = sp[5];
    const dataCap = g1B * g1D + g2B * g2D;

    const bits = [];
    const pushBits = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
    pushBits(0b0100, 4); // Byte mode
    pushBits(bytes.length, version <= 9 ? 8 : 16);
    for (const b of bytes) pushBits(b, 8);
    const maxBits = dataCap * 8;
    for (let i = 0; i < 4 && bits.length < maxBits; i++) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);
    const raw = [];
    for (let i = 0; i < bits.length; i += 8) {
      let v = 0;
      for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
      raw.push(v);
    }
    const pad = [0xec, 0x11];
    for (let i = 0; raw.length < dataCap; i++) raw.push(pad[i % 2]);

    const dataBlocks = [], ecBlocks = [];
    let offset = 0;
    for (let i = 0; i < g1B; i++) {
      const blk = raw.slice(offset, offset + g1D);
      offset += g1D;
      dataBlocks.push(blk);
      ecBlocks.push(rsRemainder(blk, ecLen));
    }
    for (let i = 0; i < g2B; i++) {
      const blk = raw.slice(offset, offset + g2D);
      offset += g2D;
      dataBlocks.push(blk);
      ecBlocks.push(rsRemainder(blk, ecLen));
    }

    const out = [];
    const maxData = Math.max(g1D, g2D);
    for (let i = 0; i < maxData; i++) {
      for (const blk of dataBlocks) if (i < blk.length) out.push(blk[i]);
    }
    for (let i = 0; i < ecLen; i++) {
      for (const blk of ecBlocks) out.push(blk[i]);
    }
    return out;
  }

  function makeMatrix(text) {
    const bytes = new TextEncoder().encode(String(text));
    const version = pickVersion(bytes.length);
    const size = version * 4 + 17;
    const mod = Array.from({ length: size }, () => new Int8Array(size));
    const isFunc = Array.from({ length: size }, () => new Uint8Array(size));

    const setF = (r, c, dark) => {
      if (r < 0 || c < 0 || r >= size || c >= size) return;
      mod[r][c] = dark ? 1 : 0;
      isFunc[r][c] = 1;
    };

    // Finder patterns + separators
    const drawFinder = (r0, c0) => {
      for (let dr = -1; dr <= 7; dr++) {
        for (let dc = -1; dc <= 7; dc++) {
          const r = r0 + dr, c = c0 + dc;
          if (r < 0 || c < 0 || r >= size || c >= size) continue;
          const inBox = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
          const dark = inBox && (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
          setF(r, c, dark);
        }
      }
    };
    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    // Timing patterns
    for (let i = 8; i < size - 8; i++) {
      setF(6, i, i % 2 === 0);
      setF(i, 6, i % 2 === 0);
    }

    // Alignment patterns
    const centers = SPECS[version][6];
    for (const r of centers) {
      for (const c of centers) {
        if ((r === 6 && c === 6) || (r === 6 && c === size - 7) || (r === size - 7 && c === 6)) continue;
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            setF(r + dr, c + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
          }
        }
      }
    }

    // Reserve format info + dark module
    for (let i = 0; i <= 8; i++) {
      if (!isFunc[8][i]) setF(8, i, false);
      if (!isFunc[i][8]) setF(i, 8, false);
    }
    for (let i = 0; i < 8; i++) {
      setF(8, size - 1 - i, false);
      setF(size - 1 - i, 8, false);
    }
    setF(size - 8, 8, true);

    // Version info for v >= 7
    if (version >= 7) {
      let rem = version;
      for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
      const bits = (version << 12) | rem;
      for (let i = 0; i < 18; i++) {
        const dark = ((bits >>> i) & 1) === 1;
        const a = size - 11 + (i % 3);
        const b = Math.floor(i / 3);
        setF(a, b, dark);
        setF(b, a, dark);
      }
    }

    // Place codewords
    const cw = buildCodewords(bytes, version);
    let bitIdx = 0;
    const totalBits = cw.length * 8;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      const upward = (((right + 1) & 2) === 0);
      for (let vert = 0; vert < size; vert++) {
        const r = upward ? size - 1 - vert : vert;
        for (let j = 0; j < 2; j++) {
          const c = right - j;
          if (isFunc[r][c]) continue;
          let dark = false;
          if (bitIdx < totalBits) dark = ((cw[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) === 1;
          mod[r][c] = dark ? 1 : 0;
          bitIdx++;
        }
      }
    }

    // Apply Mask 0 ((r + c) % 2 === 0) and write format bits for Level M (00) + Mask 0 (000) -> 00000
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!isFunc[r][c] && ((r + c) % 2 === 0)) mod[r][c] ^= 1;
      }
    }
    // Format info for ECC M (00) + Mask 0 (000) after BCH + XOR 0x5412 = 0x5412
    const fmt = 0x5412;
    for (let i = 0; i <= 5; i++) setF(8, i, ((fmt >>> (14 - i)) & 1) === 1);
    setF(8, 7, ((fmt >>> 8) & 1) === 1);
    setF(8, 8, ((fmt >>> 7) & 1) === 1);
    setF(7, 8, ((fmt >>> 6) & 1) === 1);
    for (let i = 9; i < 15; i++) setF(14 - i, 8, ((fmt >>> (14 - i)) & 1) === 1);
    for (let i = 0; i < 8; i++) setF(8, size - 1 - i, ((fmt >>> i) & 1) === 1);
    for (let i = 8; i < 15; i++) setF(size - 15 + i, 8, ((fmt >>> i) & 1) === 1);
    setF(size - 8, 8, true);

    return { mod, size };
  }

  function toSVG(text, px = 200) {
    const { mod, size } = makeMatrix(text);
    const pad = 4;
    const total = size + pad * 2;
    let d = '';
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (mod[r][c]) d += `M${c + pad},${r + pad}h1v1h-1z`;
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${px}" height="${px}" shape-rendering="crispEdges" role="img" aria-label="QR Code"><rect width="${total}" height="${total}" rx="2" fill="#ffffff"/><path d="${d}" fill="#0f172a"/></svg>`;
  }

  return { toSVG };
})();
