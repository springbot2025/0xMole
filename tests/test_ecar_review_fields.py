import unittest

from oxmole.ecar_review_fields import project
from oxmole.event import normalize


TARGET='a878891d-a2d6-4b64-9341-910b50a1d8ad'

def row(obj,action,**fields):
    return {'_source_path':'data/node/ecar.json','hostname':'node','timestamp':'2019-09-24T14:36:01Z',
            'object':obj,'action':action,'objectID':TARGET,'properties':{'image_path':r'C:\Windows\System32\viewer.exe',**fields}}

def view(record):return project(normalize(record),record)


class EcarReviewFieldsTest(unittest.TestCase):
    def test_process_open_has_only_an_opaque_object_not_a_target_image_or_right(self):
        r=row('PROCESS','OPEN',command_line='example-target.exe --password private-token',parent_image_path=r'C:\secret\parent.exe',
              target_image=r'C:\Windows\System32\lsass.exe',access_mask='0xFFFF')
        operation,(image,detail)=view(r)
        self.assertEqual(operation,'ecar/process/open');self.assertEqual(image,'viewer.exe')
        self.assertRegex(detail,r'object-[0-9a-f]{16}');self.assertIn('unspecified',detail)
        for word in (TARGET,'lsass','example-target','password','private','0xFFFF','parent.exe'):
            self.assertNotIn(word,detail)
        old=detail;r['hostname']='elsewhere';r['_source_path']='data/elsewhere/ecar.json'
        self.assertNotEqual(view(r)[1][1],old)
        for key in (None,'0'*36,'00000000-0000-0000-0000-000000000000',True):
            r['objectID']=key;self.assertIn('target object=unknown',view(r)[1][1])
        r['properties']['image_path']='viewer.exe'
        self.assertEqual(view(r)[1][0],'viewer.exe')
        r['properties']['image_path']=r'bad\viewer.exe'
        self.assertIsNone(view(r))

    def test_browser_rename_and_file_replacement_are_observations_only(self):
        r=row('FILE','RENAME',file_path=r'C:\Users\individual\Downloads\manual.pdf.crdownload',
              new_path=r'C:\Users\individual\Downloads\manual.pdf',command_line='irrelevant treatment')
        operation,(image,detail)=view(r);self.assertEqual(operation,'ecar/file/rename');self.assertEqual(image,'viewer.exe')
        self.assertEqual(detail,'FILE RENAME; source basename="manual.pdf.crdownload"; destination basename="manual.pdf"')
        for marker in ('Users','individual','downloaded','successful','installed','TA'):
            self.assertNotIn(marker,detail)
        r['properties']['file_path']=r'C:\updates\manifest.tmp';r['properties']['new_path']=r'C:\app\manifest.json'
        self.assertEqual(view(r)[1][1],'FILE RENAME; source basename="manifest.tmp"; destination basename="manifest.json"')
        del r['properties']['new_path'];self.assertIsNone(view(r))
        r['properties']['new_file_path']='alternate.pdf';self.assertIsNone(view(r))

    def test_read_never_exports_contents_parent_directories_or_opaque_values(self):
        r=row('FILE','READ',file_path=r'\Device\HarddiskVolume2\Users\individual\Reports\Review 42.xlsx',size='4096',
              contents='a confidential native payload');operation,(image,detail)=view(r)
        self.assertEqual((operation,image,detail),('ecar/file/read','viewer.exe','FILE READ; file basename="Review 42.xlsx"; size=4096'))
        for bad in ('https://user:secret@example.org/r.txt?token=abc', r'C:\logs\api_key_privatevalue.txt',
                    r'C:\logs\..\other.txt', 'C:\\logs\\ignore\nnext.txt',r'C:\logs\sk-abcdefgh123456789.txt',
                    r'C:\logs\api%3dsecret.txt',r'C:\logs\data.txt:stream',{'file':'malformed'},r'relative\name.txt'):
            with self.subTest(bad=bad):
                self.assertIsNone(view(row('FILE','READ',file_path=bad)))
        r['properties']['size']='-1';self.assertNotIn('size=',view(r)[1][1])

    def test_flow_cites_exact_tuple_direction_and_protocol(self):
        r=row('FLOW','START',src_ip='192.0.2.8',src_port='5001',dest_ip='2001:db8::3',dest_port=443,
              direction='outbound',l4protocol='6',status='success',secret='irrelevant')
        op,(image,detail)=view(r);self.assertEqual(op,'ecar/flow/start')
        self.assertEqual(detail,'FLOW START; outbound TCP; src=192.0.2.8:5001; dst=[2001:db8::3]:443')
        r['properties']['direction']='inbound';r['properties']['l4protocol']=17
        self.assertIn('inbound UDP; src=192.0.2.8:5001',view(r)[1][1])
        for name,bad in [('src_ip','127.0.0.1?secret=private'),('dest_ip','0.0.0.0'),('src_port',True),('dir','bad'),
                         ('dest_port',65536),('l4protocol','https'),('src_ip','fe80::11%secret')]:
            r2={**r,'properties':{**r['properties'],('direction' if name=='dir' else name):bad}}
            self.assertIsNone(view(r2),name)

    def test_conflicting_metadata_missing_source_and_unhandled_operations(self):
        r=row('FILE','READ',file_path=r'C:\docs\readme.pdf');r['properties']['ObjectID']='false'
        self.assertIsNone(view(r));del r['properties']['ObjectID'];r['properties']['image_path']=r'C:\users\token_privatevalue.exe'
        self.assertIsNone(view(r))
        for k,v in [('object','UNKNOWN'),('action','WRITE'),('_source_path','data/node/mail.json'),('hostname',''),('timestamp',None),('properties',None)]:
            rr=row('FILE','READ',file_path=r'C:\docs\readme.pdf');rr[k]=v
            self.assertIsNone(view(rr),k)

if __name__=='__main__':unittest.main()
