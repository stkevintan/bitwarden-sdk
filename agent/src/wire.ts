/** SSH wire encoding (RFC 4251 §5) for the agent protocol. */

export class Reader {
  private o = 0;
  constructor(private b: Uint8Array) {}
  get done() {
    return this.o >= this.b.length;
  }
  byte(): number {
    if (this.o >= this.b.length) throw new Error("truncated message");
    return this.b[this.o++]!;
  }
  u32(): number {
    if (this.o + 4 > this.b.length) throw new Error("truncated message");
    const v = ((this.b[this.o]! << 24) >>> 0) + (this.b[this.o + 1]! << 16) + (this.b[this.o + 2]! << 8) + this.b[this.o + 3]!;
    this.o += 4;
    return v;
  }
  bytes(n: number): Uint8Array {
    if (this.o + n > this.b.length) throw new Error("truncated message");
    const v = this.b.subarray(this.o, this.o + n);
    this.o += n;
    return v;
  }
  string(): Uint8Array {
    return this.bytes(this.u32());
  }
  text(): string {
    return new TextDecoder().decode(this.string());
  }
  bool(): boolean {
    return this.byte() !== 0;
  }
}

export function u32(n: number): Uint8Array {
  return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
}

export function cat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function str(v: Uint8Array | string): Uint8Array {
  const b = typeof v === "string" ? new TextEncoder().encode(v) : v;
  return cat(u32(b.length), b);
}

/** Positive big-endian integer as an SSH mpint (leading zero when the top bit is set). */
export function mpint(b: Uint8Array): Uint8Array {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  let v = b.subarray(i);
  if (v.length === 1 && v[0] === 0) v = new Uint8Array(0);
  if (v.length && v[0]! & 0x80) v = cat(new Uint8Array([0]), v);
  return str(v);
}

/** A framed agent message: uint32 length, then type and payload. */
export function frame(type: number, ...payload: Uint8Array[]): Uint8Array {
  const body = cat(new Uint8Array([type]), ...payload);
  return cat(u32(body.length), body);
}
