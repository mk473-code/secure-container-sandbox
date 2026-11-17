"""Small dependency-free, text-only PDF reports from retained evidence.

ASCII-safe PDF output, bounded content, explicit truncation. No HTML execution,
external resources, scripts, embedded files or automatically fetched images.
"""
import json
import textwrap
from phase2.storage import utcnow


def pdf_report(title, rows):
    header = [title, 'Generated: '+utcnow(),
              'Retained historical evidence only. Missing records do not prove safety.',
              'No live environment or cloud verification is implied.', '']
    text = json.dumps(rows, indent=2, ensure_ascii=True)
    if len(text) > 60000:
        text = text[:60000] + '\n[TRUNCATED: use JSON export for complete retained records]'
    lines = header + [part for line in text.splitlines()
                      for part in (textwrap.wrap(line, width=95, replace_whitespace=False) or [''])]
    pages = [lines[i:i+53] for i in range(0, len(lines), 53)] or [[]]
    # 1 catalog, 2 pages root, 3 font, then page/content object pairs.
    objects = [b'<< /Type /Catalog /Pages 2 0 R >>', b'',
               b'<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>']
    kids = []
    for page_lines in pages:
        page_id = len(objects)+1
        content_id = page_id+1
        kids.append(str(page_id)+' 0 R')
        objects.append(('<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] '
                        '/Resources << /Font << /F1 3 0 R >> >> /Contents '+str(content_id)+' 0 R >>').encode())
        instructions = ['BT /F1 9 Tf 40 755 Td 13 TL']
        for line in page_lines:
            safe = line.encode('ascii', 'replace').decode().replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)')
            instructions.append('('+safe+') Tj T*')
        instructions.append('ET')
        stream = '\n'.join(instructions).encode()
        objects.append(('<< /Length '+str(len(stream))+' >>\nstream\n').encode()+stream+b'\nendstream')
    objects[1] = ('<< /Type /Pages /Count '+str(len(pages))+' /Kids ['+' '.join(kids)+'] >>').encode()
    output = bytearray(b'%PDF-1.4\n')
    offsets = [0]
    for i, obj in enumerate(objects, 1):
        offsets.append(len(output))
        output.extend((str(i)+' 0 obj\n').encode()+obj+b'\nendobj\n')
    xref = len(output)
    output.extend(('xref\n0 '+str(len(offsets))+'\n0000000000 65535 f \n').encode())
    for offset in offsets[1:]:
        output.extend(('%010d 00000 n \n' % offset).encode())
    output.extend(('trailer\n<< /Size '+str(len(offsets))+' /Root 1 0 R >>\nstartxref\n'+str(xref)+'\n%%EOF\n').encode())
    return bytes(output)
