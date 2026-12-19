// Optional host-supplied Artifact Tool backend. No paths or formulas from models.
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';

const require = createRequire(path.join(path.resolve(process.argv[2]), '_artifact_host.cjs'));
const {Workbook, SpreadsheetFile} = await import(pathToFileURL(require.resolve('@oai/artifact-tool')).href);
let input = '';
for await (const chunk of process.stdin) input += chunk;
const document = JSON.parse(input);
const workbook = Workbook.create();
const previews = [];
const sheets = [...document.sheets, {name:'Provenance', rows:[['Source', 'Message', 'Source version', 'Message revision', 'SHA256'],
  ...document.sources.map(s=>[s.source_ref, s.message_ref, s.source_version, s.message_revision, s.content_sha256])]}];
for (const data of sheets) {
  const sheet = workbook.worksheets.add(data.name);
  sheet.showGridLines = false;
  // Quote formula-shaped source text so it remains literal data in Excel.
  const values = data.rows.map(row=>row.map(v=>typeof v==='string' && /^[=+@-]/.test(v) ? "'"+v : v));
  sheet.getRange('A1').write(values);
  const used = sheet.getUsedRange();
  used.format.font = {name:'Arial',size:11,color:'#000000'};
  used.format.verticalAlignment = 'center';
  used.format.rowHeight = 28;
  sheet.getRangeByIndexes(0,0,1,values[0].length).format = {
    fill:'#243746',font:{name:'Arial',size:11,bold:true,color:'#FFFFFF'},rowHeight:30};
  for(let col=0;col<values[0].length;col++) {
    const length=Math.max(...data.rows.map(row=>String(row[col]??'').length));
    sheet.getRangeByIndexes(0,col,values.length,1).format.columnWidth=Math.max(12,length+4);
  }
}
workbook.recalculate();
const scan = await workbook.inspect({kind:'match',searchTerm:'#REF!|#DIV/0!|#VALUE!|#NAME\\?|#NUM!|#NULL!|#SPILL!|#CALC!',
  options:{useRegex:true,maxResults:30},maxChars:4000});
// The Python caller reopens and compares every cell and all source anchors.
for (const sheet of workbook.worksheets.items) {
  const preview = await workbook.render({sheetName:sheet.name,autoCrop:'all',scale:1,format:'png'});
  previews.push(Buffer.from(await preview.arrayBuffer()).toString('base64'));
}
const output = await SpreadsheetFile.exportXlsx(workbook);
const staging = await fs.mkdtemp(path.join(os.tmpdir(), 'xuanwu-xlsx-'));
try {
  const filename = path.join(staging, 'rendition.xlsx');
  await output.save(filename);
  process.stdout.write('XUANWU_XLSX_RESULT='+JSON.stringify({xlsx:(await fs.readFile(filename)).toString('base64'),previews})+'\n');
} finally {
  await fs.rm(staging, {recursive:true,force:true});
}
