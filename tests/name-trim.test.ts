// Name comparison drops only U+0020 at both ends (simplified RFC 5280 § 7.1, docs/grenzen.md), never tab,
// newline, NBSP or U+FEFF. Checked through the tsa field (checkTsaName -> sameName); the signer subject is 'TSA'.
import { verifyTimestampToken } from '../src/lib/index.ts';
import type { Reason } from '../src/lib/index.ts';
import { tlv } from '../src/lib/der.ts';
import { build, nameWith, type Opts } from './token-builder.ts';

async function reason(o: Opts): Promise<Reason | 'ok'> {
  const t = build(o);
  const r = await verifyTimestampToken(t.token, t.imprint, [t.caPem], {});
  return r.ok ? 'ok' : r.reason;
}
const dir = (cn: string, tag = 0x0c) => tlv(0xa0, tlv(0xa4, nameWith(tag, cn)));

describe('names: only U+0020 is dropped at the ends', () => {
  it('outer and inner spaces still compare equal', async () => {
    expect(await reason({ tstExtra: [dir('  TSA  ')] })).toBe('ok');
    expect(await reason({ tstExtra: [dir(' tsa ', 0x16)] })).toBe('ok');
  });
  it.each([
    ['trailing newline', 'TSA\n'],
    ['leading newline', '\nTSA'],
    ['trailing tab', 'TSA\t'],
    ['leading tab', '\tTSA'],
    ['trailing NBSP', 'TSA '],
    ['leading NBSP', ' TSA'],
    ['leading U+FEFF', '﻿TSA'],
    ['trailing carriage return', 'TSA\r'],
  ])('%s makes a different name', async (_label, cn) => {
    expect(await reason({ tstExtra: [dir(cn)] })).toBe('tsa-mismatch');
  });
  it('a space around a tab is still not the plain name', async () => {
    expect(await reason({ tstExtra: [dir(' TSA\t ')] })).toBe('tsa-mismatch');
  });
});
