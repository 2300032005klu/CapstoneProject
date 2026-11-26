// Validate the authenticated response before handing it to the browser download UI.
export async function pdfDownload(response, scanId) {
  const data = response.data;
  if (!(data instanceof Blob) || data.type.split(';')[0] !== 'application/pdf' ||
      await data.slice(0, 5).text() !== '%PDF-') {
    throw new Error('The server did not return a valid PDF report. Please retry.');
  }
  return { url: URL.createObjectURL(data), filename: `vulnerability-scan-${scanId}.pdf` };
}

export function saveDownload(download) {
  const anchor = document.createElement('a');
  anchor.href = download.url;
  anchor.download = download.filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(download.url), 60_000);
}
