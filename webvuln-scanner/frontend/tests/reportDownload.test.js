import test from 'node:test';
import assert from 'node:assert/strict';
import { pdfDownload } from '../src/services/reportDownload.js';

test('PDF download preserves bytes and names the requested scan', async () => {
  const data = new Blob(['%PDF-1.4\nfixture'], {type: 'application/pdf'});
  const download = await pdfDownload({data}, 7);
  assert.equal(download.filename, 'vulnerability-scan-7.pdf');
  assert.equal(await (await fetch(download.url)).text(), await data.text());
  URL.revokeObjectURL(download.url);
});

test('HTML/error content cannot be offered as a PDF download', async () => {
  for (const data of [new Blob(['<html>Error</html>'], {type: 'text/html'}), new Blob(['{"error":"denied"}'], {type: 'application/pdf'})]) {
    await assert.rejects(pdfDownload({data}, 7), /valid PDF/);
  }
});
