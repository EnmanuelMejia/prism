#!/usr/bin/env python3
"""Generate the foreign .xlsx fixtures for il-sheets-core's import tests.

The packages are built with Python's zipfile module and their XML
parts are authored by hand in Excel shape -- NOT produced by
il_sheets_core::to_xlsx -- so the import tests pin the importer
against a genuinely foreign producer.

foreign.xlsx         -- ZIP_STORED entries (readable by il-zip).
foreign-deflated.xlsx -- the same parts, ZIP_DEFLATED (Excel's
                         default; imports identically since L-155).
foreign-bzip2.xlsx   -- the same parts, ZIP_BZIP2 (method 12; the
                         importer refuses it typed, naming the entry).
"""
import os
import zipfile

MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"
DECL = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'

CONTENT_TYPES = DECL + (
    f'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
    '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
    '<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
    '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>'
    '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
    '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
    "</Types>"
)

ROOT_RELS = DECL + (
    f'<Relationships xmlns="{PKG_REL}">'
    f'<Relationship Id="rId1" Type="{REL}/officeDocument" Target="xl/workbook.xml"/>'
    "</Relationships>"
)

WORKBOOK = DECL + (
    f'<workbook xmlns="{MAIN}" xmlns:r="{REL}">'
    '<fileVersion appName="xl" lastEdited="7"/>'
    "<workbookPr/>"
    "<sheets>"
    '<sheet name="Foreign" sheetId="1" r:id="rId1"/>'
    '<sheet name="Second" sheetId="2" r:id="rId2"/>'
    "</sheets>"
    "<definedNames>"
    '<definedName name="TaxRate">Foreign!$B$1</definedName>'
    "</definedNames>"
    '<calcPr calcId="191029"/>'
    "</workbook>"
)

WORKBOOK_RELS = DECL + (
    f'<Relationships xmlns="{PKG_REL}">'
    f'<Relationship Id="rId1" Type="{REL}/worksheet" Target="worksheets/sheet1.xml"/>'
    f'<Relationship Id="rId2" Type="{REL}/worksheet" Target="worksheets/sheet2.xml"/>'
    f'<Relationship Id="rId3" Type="{REL}/styles" Target="styles.xml"/>'
    f'<Relationship Id="rId4" Type="{REL}/sharedStrings" Target="sharedStrings.xml"/>'
    "</Relationships>"
)

SHEET1 = DECL + (
    f'<worksheet xmlns="{MAIN}" xmlns:r="{REL}">'
    '<dimension ref="A1:E5"/>'
    '<sheetViews><sheetView workbookViewId="0"><selection activeCell="A1" sqref="A1"/></sheetView></sheetViews>'
    '<sheetFormatPr defaultRowHeight="15"/>'
    "<sheetData>"
    '<row r="1" spans="1:5">'
    '<c r="A1" t="inlineStr"><is><t>inline hello</t></is></c>'
    '<c r="B1" t="s"><v>0</v></c>'
    '<c r="C1"><v>3.5</v></c>'
    '<c r="D1" s="1"><v>2.5</v></c>'
    '<c r="E1" t="s"><v>2</v></c>'
    "</row>"
    "<row r=\"2\">"
    '<c t="b"><v>1</v></c>'
    "<c><v>7</v></c>"
    '<c t="e"><v>#DIV/0!</v></c>'
    "</row>"
    "<row>"
    '<c r="A3"><f>C1*2</f><v>999</v></c>'
    "</row>"
    '<row r="5">'
    '<c r="A5" t="s"><v>1</v></c>'
    "</row>"
    "</sheetData>"
    '<mergeCells count="1"><mergeCell ref="A5:B5"/></mergeCells>'
    '<dataValidations count="1">'
    '<dataValidation type="list" allowBlank="1" showDropDown="0" sqref="A2">'
    '<formula1>"a,b"</formula1>'
    "</dataValidation>"
    "</dataValidations>"
    "</worksheet>"
)

SHEET2 = DECL + (
    f'<worksheet xmlns="{MAIN}">'
    "<sheetData>"
    '<row r="1"><c r="A1" s="1"/></row>'
    "</sheetData>"
    "</worksheet>"
)

SHARED_STRINGS = DECL + (
    f'<sst xmlns="{MAIN}" count="3" uniqueCount="3">'
    "<si><r><rPr><b/></rPr><t>rich </t></r><r><t>text</t></r></si>"
    "<si><t>plain</t></si>"
    '<si><t xml:space="preserve"> padded </t></si>'
    "</sst>"
)

STYLES = DECL + (
    f'<styleSheet xmlns="{MAIN}">'
    '<numFmts count="1"><numFmt numFmtId="164" formatCode="0.000"/></numFmts>'
    '<fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts>'
    '<fills count="2"><fill><patternFill patternType="none"/></fill>'
    '<fill><patternFill patternType="gray125"/></fill></fills>'
    '<borders count="1"><border/></borders>'
    '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
    '<cellXfs count="2">'
    '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
    '<xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>'
    "</cellXfs>"
    "</styleSheet>"
)

CORE_PROPS = DECL + (
    '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties">'
    "<dc:title xmlns:dc=\"http://purl.org/dc/elements/1.1/\">Foreign fixture</dc:title>"
    "</cp:coreProperties>"
)

PARTS = [
    ("[Content_Types].xml", CONTENT_TYPES),
    ("_rels/.rels", ROOT_RELS),
    ("xl/workbook.xml", WORKBOOK),
    ("xl/_rels/workbook.xml.rels", WORKBOOK_RELS),
    ("xl/worksheets/sheet1.xml", SHEET1),
    ("xl/worksheets/sheet2.xml", SHEET2),
    ("xl/sharedStrings.xml", SHARED_STRINGS),
    ("xl/styles.xml", STYLES),
    ("docProps/core.xml", CORE_PROPS),
]


def build(name, compression):
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), name)
    with zipfile.ZipFile(path, "w", compression) as zf:
        for part_name, xml in PARTS:
            # Fixed DOS timestamp so regeneration is byte-stable.
            info = zipfile.ZipInfo(part_name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = compression
            zf.writestr(info, xml)
    print("wrote", path)


if __name__ == "__main__":
    build("foreign.xlsx", zipfile.ZIP_STORED)
    build("foreign-deflated.xlsx", zipfile.ZIP_DEFLATED)
    build("foreign-bzip2.xlsx", zipfile.ZIP_BZIP2)
