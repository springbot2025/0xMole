"""Native XML, static fallback, and bounded review routing with public harmless commands."""
from types import SimpleNamespace
import unittest
from xml.etree import ElementTree as ET

from oxmole.detection import collect, predict
from oxmole.powershell_retention import review_packet

def record(n, text, pid='314'):
    root = ET.Element('Event')
    system = ET.SubElement(root,'System')
    ET.SubElement(system,'Provider',Name='Microsoft-Windows-PowerShell')
    for k,v in {'EventID':'4104','Computer':'lab.invalid','Channel':'Microsoft-Windows-PowerShell/Operational','EventRecordID':str(n)}.items():
        ET.SubElement(system,k).text=v
    ET.SubElement(system,'TimeCreated',SystemTime='2025-01-12T09:32:01Z')
    if pid is not None:
        ET.SubElement(system,'Execution',ProcessID=pid)
    event = ET.SubElement(root,'EventData')
    fields={'MessageNumber':'1','MessageTotal':'1','ScriptBlockText':text,
            'ScriptBlockId':f'd2222222-1234-4321-9876-{n:012d}'}
    if pid is None:
        fields['ExecutionProcessID']='314'
    for name,value in fields.items():
        ET.SubElement(event,'Data',Name=name).text=value
    return str(n), {'raw_text':ET.tostring(root,encoding='unicode'),'_source_path':'data/endpoint/powershell.xml'}

class NativeRoute(unittest.TestCase):
    def test_gates_and_limit_use_original_physical_rows(self):
        remote = 'Invoke-Command -ComputerName test.invalid -ScriptBlock { Get-Service }'
        archive = 'Compress-Archive -LiteralPath $docs -DestinationPath $archive'
        definition = 'function Backup { '+archive+' }'
        bind = '$docs=Get-ChildItem -Path $root -Recurse -Include *.docx,*.pdf; '
        records = [record(1,remote),record(2,remote),record(3,archive),record(4,bind+archive),
                   record(5,'Get-Help '+archive),record(6,definition),record(7,remote,None)]
        static = predict(collect(records))
        self.assertEqual(static['physical_id_set'],[])
        rows = collect(records,review_context=True)
        self.assertEqual(predict([r for r in rows if not r.review_only])['physical_id_set'],[])
        qualified = {r.ident for r in rows if r.review_role=='qualified-powershell-statement'}
        self.assertEqual(qualified,{'1','2','4'})
        for row in rows:
            if row.ident in qualified:
                self.assertEqual({name for name,_ in row.direct_facts},{'actor','operation','arguments','context'})
                self.assertNotIn('test.invalid',repr(row.direct_facts))
                self.assertNotIn('$docs',repr(row.direct_facts))
        reviewer = SimpleNamespace(rows=rows,selected=set())
        new = review_packet(reviewer,[])
        self.assertEqual({rows[i].ident for i in new},{'1','4'})
        reviewer.selected={'1','4'}
        self.assertEqual([rows[i].ident for i in review_packet(reviewer,[])],['2'])
        self.assertEqual(review_packet(reviewer,[SimpleNamespace(anchors=[i for i,r in enumerate(rows) if r.ident=='2'])]),[])

if __name__=='__main__':
    unittest.main()
