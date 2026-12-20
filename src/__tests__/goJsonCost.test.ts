/**
 * What decoding an operator body costs (auth-service#25): a body at the 1 MiB cap used to hold the event loop for about
 * 110 ms, and for several hundred when it was many small keys, which stalls introspection for every other service.
 *
 * The compiled build (dist/, which `npm test` builds first) is what is measured, not the ts-jest transform of the
 * source, which runs this code about ten times slower. Each case is its best run, and its bound is a multiple of the time
 * one fixed linear pass over a buffer of the same size takes (UNIT), measured in the same stretch of the same process. The
 * cases take 0.3 to 50 UNITs on a development machine; a bound in milliseconds failed on a slow or busy machine (meta#334),
 * where the same bound in UNITs holds, because the machine slows UNIT as much as the decoder. So only a regression in kind
 * (a quadratic, or a cost per character ten times what it is) fails; a constant factor under about two is not seen. Correctness of the decoder is vaultParity.test.ts's and the Go fuzz.
 */
import { join } from "node:path";

import type * as GoJson from "../goJson";
import { MAX_OPERATOR_BODY } from "../vault";

// eslint-disable-next-line @typescript-eslint/no-require-imports -- the compiled build, by path, is what is measured
const { decodeFirst, unmarshal } = require(join(__dirname, "..", "..", "dist", "goJson.js")) as typeof GoJson;

const BS = "\\";
const REGISTER = { accountToken: "string", symbol: "string", faction: "string", email: "string" } as const;
const REGISTERED = { data: { token: "string", agent: { symbol: "string", credits: "int" } } } as const;

/** `head`, then `unit` repeated to fill MAX_OPERATOR_BODY bytes, then `tail`. */
function body(head: string, unit: string, tail: string): Buffer {
  const reps = Math.floor((MAX_OPERATOR_BODY - head.length - tail.length) / Buffer.byteLength(unit));
  return Buffer.from(head + unit.repeat(reps) + tail, "utf8");
}

function millis(f: () => void): number {
  const t = process.hrtime.bigint();
  f();
  return Number(process.hrtime.bigint() - t) / 1e6;
}

/** The bound of every case, in UNITs: the cases take 0.3 to 50 on a development machine, a quadratic body takes thousands. */
const LIMIT = 100;

const SCAN = new Uint8Array(MAX_OPERATOR_BODY).fill(1);
/** Four passes over the bytes of a full body, summing them: the ruler a decoder's time is read against. */
function scan(): number {
  let sum = 0;
  // eslint-disable-next-line @typescript-eslint/prefer-for-of -- for-of over a typed array runs about ten times slower, and the ruler is to be short
  for (let pass = 0; pass < 4; pass++) for (let i = 0; i < SCAN.length; i++) sum += SCAN[i] ?? 0;
  return sum;
}

const key = (n: number): string => `"k${String(n)}":0`;
const INVALID_UTF8 = Buffer.concat([Buffer.from('{"accountToken":"'), Buffer.from("a\xff".repeat(MAX_OPERATOR_BODY / 4), "latin1"), Buffer.from('"}')]);

/** Name, body. */
const CASES: [string, Buffer][] = [
  ["one long string", body('{"accountToken":"', "a", '"}')],
  ["a string of escapes", body('{"accountToken":"', `${BS}u00e9`, '"}')],
  ["a string of surrogate pairs", body('{"accountToken":"', `${BS}ud83d${BS}ude00`, '"}')],
  ["a string of raw multi-byte UTF-8", body('{"accountToken":"', "é\u{1F600}", '"}')],
  ["a string of invalid UTF-8, every other byte", INVALID_UTF8],
  ["an array of numbers", body('{"x":[', "1,", "1]}")],
  ["an array of objects", body('{"x":[', "{},", "{}]}")],
  ["an array of nulls", body('{"x":[', "null,", "null]}")],
  ["an array of true", body('{"x":[', "true,", "true]}")],
  ["an array of false", body('{"x":[', "false,", "false]}")],
  ["a key of null, repeated", body("{", '"k":null,', '"symbol":"b"}')],
  ["many unknown keys", body("{", '"k":1,', '"symbol":"b"}')],
  ["many distinct unknown keys", Buffer.from(`{${Array.from({ length: 60000 }, (_, i) => key(i)).join(",")},"symbol":"b"}`)],
  ["one key repeated, folded", body("{", '"ACCOUNTTOKEN":"a",', '"symbol":"b"}')],
  ["a number of a million digits", body('{"x":', "9", "}")],
  ["whitespace", body("", " ", '{"accountToken":"a"}')],
];

/**
 * The fastest of up to ten runs, stopping at the first under `limit`, after one untimed run (the first is the cold one,
 * when the code is still being compiled). A machine too busy to run the code is slow on every run in a stretch, so a run
 * is repeated; code that is slow in kind is slow on all ten.
 */
function best(f: () => void, limit: number): number {
  f();
  let took = Infinity;
  for (let run = 0; run < 10 && took >= limit; run++) took = Math.min(took, millis(f));
  return took;
}

/** The decoder's time in UNITs: its best run against the best run of scan(), taken just before it. */
function units(f: () => void, limit: number): number {
  const unit = best(scan, Infinity);
  return best(f, limit * unit) / unit;
}

describe("decoding a body of the operator cap's size", () => {
  it.each(CASES)("%s: decodeFirst", (_name, buf) => {
    expect(buf.length).toBeLessThanOrEqual(MAX_OPERATOR_BODY + 20);
    expect(units(() => decodeFirst(buf, REGISTER, "api.registerRequest"), LIMIT)).toBeLessThan(LIMIT);
  });

  it.each(CASES)("%s: unmarshal", (_name, buf) => {
    const run = (): void => {
      try {
        unmarshal(buf, REGISTERED, "spacetraders.rawRegisterResponse");
      } catch {
        // a body that is not an answer of that shape fails; what is measured is the way there
      }
    };
    expect(units(run, LIMIT)).toBeLessThan(LIMIT);
  });

  it("an int field of a million digits is out of range without a BigInt of it", () => {
    const digits = body('{"data":{"agent":{"credits":', "9", "}}}");
    let error = "";
    const run = (): void => {
      try {
        unmarshal(digits, REGISTERED, "spacetraders.rawRegisterResponse");
      } catch (err) {
        error = (err as Error).message;
      }
    };
    expect(units(run, LIMIT)).toBeLessThan(LIMIT);
    expect(error).toMatch(/^json: cannot unmarshal number 9+ into Go struct field /);
  });

  it("keeps what the struct is for, wherever the body spreads", () => {
    const buf = Buffer.from(`{"x":[1,"s",{"accountToken":"inner"}],"AccountToken":"outer","y":{"symbol":"no"},"SYMBOL":"S","faction":null}`);
    expect(decodeFirst(buf, REGISTER, "api.registerRequest")).toEqual({ accountToken: "outer", symbol: "S", faction: "", email: "" });
  });

  it("turns each invalid byte of a kept string into one U+FFFD", () => {
    const buf = Buffer.concat([Buffer.from('{"accountToken":"a'), Buffer.from([0xff, 0xc3, 0x28, 0xe2, 0x82, 0xc3, 0xa9]), Buffer.from('b\\n"}')]);
    expect(decodeFirst(buf, REGISTER, "api.registerRequest").accountToken).toBe("a��(��éb\n");
  });

  it("reports input cut off inside an escape as Go's scanner does (a space follows the end of an Unmarshal's input)", () => {
    const cut = (text: string): string => {
      try {
        unmarshal(Buffer.from(text), REGISTERED, "x.y");
        return "";
      } catch (err) {
        return (err as Error).message;
      }
    };
    expect(cut('"\\')).toBe("invalid character ' ' in string escape code");
    expect(cut('"\\u12')).toBe("invalid character ' ' in \\u hexadecimal character escape");
    expect(cut('{"a":"\\ud800\\')).toBe("invalid character ' ' in string escape code");
    expect(() => decodeFirst(Buffer.from('"\\'), REGISTER, "x.y")).toThrow("unexpected EOF");
  });
});
