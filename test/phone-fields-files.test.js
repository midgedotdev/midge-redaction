import { it, expect } from 'vitest';
import { redactBody, redactText } from '../src/index.js';

// 2026-11-27 audit: an invoicing app (Thai B2B) sent {"soldToOrBillToTel":"0655196648","companyTel":"0-2324-0781"}.
// PHONE only knows numbers that start with '+', so national numbers in phone fields stayed readable.
it('masks national-format numbers in phone fields', () => {
  const body = JSON.stringify({
    soldToOrBillToTel: '0655196648',
    companyTel: '0-2324-0781',
    phoneNumber: '(034)428009-13',
    mobileNo: 5551234567,
    contact: { mobile: '+66 81 234 5678', whatsapp: '0812345678' },
    companyFaxNo: '034-883-421',
    soldToTel: '038 493159038 494076',
    contactTel: '02-123-4567, 02-123-4568',
  });
  const out = JSON.parse(redactBody(body, 'application/json'));
  expect(out.soldToOrBillToTel).toBe('********48');
  expect(out.companyTel).toBe('*-****-**81');
  expect(out.phoneNumber).toBe('(***)******-13');
  expect(out.mobileNo).toBe('********67');
  expect(out.contact.mobile).toBe('+66 8* *** **78');
  expect(out.contact.whatsapp).toBe('********78');
  expect(out.companyFaxNo).toBe('***-***-*21');
  expect(out.soldToTel).toBe('*** ********* ****76'); // two numbers in one field
  expect(out.contactTel).toBe('**-***-****, **-***-**68');
});

it('leaves phone fields that hold no number, and numbers in other fields, alone', () => {
  const body = JSON.stringify({
    phoneNumberConfirmed: false,
    telephoneType: 'mobile',
    hotel: '1234567',
    hotelTel: '',
    phone: '-',
    phoneExt: '12',
    phoneVerifiedAt: '2026-11-27',
    customerCode: '0001040930',
    invoiceNo: '0049280439',
  });
  expect(redactBody(body, 'application/json')).toBe(body);
});

it('masks phone fields in JSON that sits inside a console line', () => {
  const line = 'selectedData [{"customerCode":"0001040930","soldToOrBillToTel":"0655196648"}]';
  expect(redactText(line)).toBe('selectedData [{"customerCode":"0001040930","soldToOrBillToTel":"********48"}]');
});

// The same app sent invoices as base64 PDF and xlsx files inside JSON bodies ({"base64File":"JVBERi0…"}).
// The rules can't look inside a file, and nobody reads base64 in a log.
const b64 = (bytes) => Buffer.from(bytes).toString('base64');
const pdf = b64(Buffer.concat([Buffer.from('%PDF-1.7\n'), Buffer.alloc(3000, 7)]));

it('replaces long base64 files in JSON with their size', () => {
  const out = JSON.parse(redactBody(JSON.stringify({ filename: 'a.pdf', base64File: pdf }), 'application/json'));
  expect(out).toEqual({ filename: 'a.pdf', base64File: '[base64 file, 3 KB]' });
  const dataUrl = `data:image/png;base64,${b64(Buffer.from(Array.from({ length: 5000 }, (_, i) => (i * 37) % 256)))}`;
  expect(JSON.parse(redactBody(JSON.stringify({ avatar: dataUrl }), 'application/json')).avatar).toBe('[base64 file, 5 KB]');
});

it('replaces long base64 runs in text, including a body cut at the capture limit', () => {
  const cut = `{"reference":["0067230642"],"base64File":"${pdf.slice(0, 2400)}`;
  expect(redactText(cut)).toBe('{"reference":["0067230642"],"base64File":"[base64 file, 2 KB]');
});

it('replaces URL-safe base64 whole, not from the middle', () => {
  const urlSafe = b64(Buffer.from(Array.from({ length: 1500 }, (_, i) => (i * 61) % 256))).replace(/\+/g, '-').replace(/\//g, '_');
  expect(urlSafe).toMatch(/[-_]/);
  expect(redactText(`https://www.bing.com/aclick?u=${urlSafe}&x=1`)).toBe('https://www.bing.com/aclick?u=[base64 file, 1 KB]&x=1');
});

it('keeps short base64, hex digests and long plain words', () => {
  const body = JSON.stringify({
    sig: b64(Buffer.alloc(300, 9)),
    sha: 'a'.repeat(64),
    hex: '0123456789abcdef'.repeat(100),
    words: 'abcdefghij'.repeat(200),
  });
  expect(redactBody(body, 'application/json')).toBe(body);
});
