/** Construct a safe Content-Disposition header for case evidence downloads. */
export function evidenceAttachmentHeader(originalName: string): string {
  const safeName = originalName
    .replace(/[\\/\x00-\x1f\x7f]/g, '_')
    .slice(0, 150)
    .trim() || 'evidence';
  // Replace malformed/unpaired Unicode surrogates before URI encoding.
  const wellFormedName = Buffer.from(safeName, 'utf8').toString('utf8');
  const asciiName = wellFormedName.replace(/[^\x20-\x7e]|[";\\]/g, '_');
  const encodedName = encodeURIComponent(wellFormedName).replace(/[!'()*]/g, (char) =>
    '%' + char.charCodeAt(0).toString(16).toUpperCase()
  );
  return `attachment; filename="${asciiName}"; filename*=UTF-8''${encodedName}`;
}
