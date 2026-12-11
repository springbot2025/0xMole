from itertools import permutations
import random
from types import SimpleNamespace
import unittest
from oxmole.powershell_retention import Retention,statement_view

def event(txt,rec=1,host='a'):
    return SimpleNamespace(event_id='4104',path='data/'+host+'/p.xml',timestamp=1000+rec,
                           fields={'provider':'microsoft-windows-powershell','channel':'microsoft-windows-powershell/operational',
                           'messagenumber':'1','messagetotal':'1','computer':host,'eventrecordid':str(rec),'scriptblocktext':txt.lower()})

class ScopeTests(unittest.TestCase):
    def test_statement_positions_and_quoted_arguments(self):
        view=statement_view(event('Compress-Archive -Path "Private File" -DestinationPath $chosen'))
        self.assertIn('compress-archive',view[1][1]);self.assertNotIn('private',str(view));self.assertNotIn('chosen',str(view))
        self.assertTrue(statement_view(event('Invoke-Command -ComputerName placeholder -ScriptBlock { Get-Date }')))
        self.assertTrue(statement_view(event('Get-Date; Compress-Archive -LiteralPath $p -DestinationPath $z')))

    def test_examples_definitions_nesting_and_simulations_are_not_top_level_operations(self):
        text='Compress-Archive -Path $p -DestinationPath $z'
        for t in ["'"+text+"'", '"'+text+'"','# '+text,'<# '+text+' #>',"@'\n"+text+"\n'@",'@"\n'+text+'\n"@',
                  'function Backup { '+text+' }','function Backup {\n'+text+'\n}', 'Get-Help '+text,
                  '$stored = { '+text+' }', 'Write-Output "manual: '+text+'"',text+' -WhatIf',text+' -?',
                  'compress-archive -path -destinationpath', 'Get-Alias '+text,'if ($false) { '+text+' }',
                  'Get-Help """'+text+'"""', 'Get-Date; <# example\n'+text+'\n#> Get-Date']:
            self.assertIsNone(statement_view(event(t)),t)
        t=event(text);t.fields['messagetotal']='2';self.assertIsNone(statement_view(t))

    def test_remote_and_archive_context_require_specific_source_relations(self):
        archive='Compress-Archive -LiteralPath $files -DestinationPath $target'
        bind='$files=Get-ChildItem -Path $dir -Include *.doc,*.xls -Recurse; '
        self.assertTrue(statement_view(event(bind+archive))[2])
        self.assertTrue(statement_view(event(bind.replace('Get-ChildItem','ChildItem')+archive))[2])
        for other in [archive,bind.replace('Get-ChildItem','Write-Output')+archive,bind.replace('*.doc,*.xls','*.txt')+archive,bind+'$files = $different; '+archive,
                      bind.replace('$files','$unrelated')+archive,'Write-Output "-Recurse -Include *.doc,*.xls"; '+archive]:
            self.assertFalse(statement_view(event(other))[2])
        remote='Invoke-Command -ComputerName $target -ScriptBlock { '
        self.assertTrue(statement_view(event(remote+'Get-Service }'))[2])
        for body in ['"Get-Process" }','Get-Help Get-Process }','Write-Output Get-Service }','function f { Get-Service } }']:
            self.assertFalse(statement_view(event(remote+body))[2])
        self.assertIsNone(statement_view(event('<# outer <# nested #>\n'+archive+'\n#>')))

    def test_fixed_budget_host_operation_diversity_and_rename_order(self):
        sample=[(event('other',i,host),typ) for host,typ,amount in [('ordinary','ordinary',70),('small','ordinary',7),('small','archive',3)] for i in range(amount)]
        def select(order,rename):
            p=Retention(limit=12);original={};objects=[]
            for j in order:
                e,typ=sample[j];identifier=f'{rename}{j}';row=SimpleNamespace(ident=identifier,activity=(e.fields['scriptblocktext'],typ));original[identifier]=j
                p.offer(e,row,len(objects),typ)
                if j in (1,4):objects.append(SimpleNamespace(ident=f'protected{j}'))
            p.restore(objects);self.assertEqual(sum(x.ident.startswith('protected') for x in objects),2)
            chosen={original[x.ident] for x in objects if x.ident in original};self.assertEqual(len(chosen),12)
            self.assertEqual({sample[i][0].fields['computer'] for i in chosen},{'ordinary','small'})
            self.assertEqual(sum(sample[i][1]=='archive' for i in chosen),3);return chosen
        sequential=list(range(len(sample)));first=select(sequential,'first');rng=random.Random(7)
        for _ in range(6):rng.shuffle(sequential);self.assertEqual(select(sequential,'renamed'),first)

    def test_small_stream_restores_original_position_and_objects(self):
        pool=Retention(10);rows=[];wanted=[]
        for n in range(8):
            obj=SimpleNamespace(ident=str(n),activity=('noop','noop'));wanted.append(obj)
            if n%2:pool.offer(event('',n),obj,len(rows),'ordinary')
            else:rows.append(obj)
        pool.restore(rows);self.assertEqual([id(x) for x in rows],[id(x) for x in wanted])

if __name__=='__main__':unittest.main()
