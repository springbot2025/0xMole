from datetime import datetime,timedelta,timezone
import unittest

from oxmole.detection import collect
if __package__ == "scripts":
    from .test_windows_sigma import record
else:
    from test_windows_sigma import record


ZERO=datetime(2025,3,17,8,10,tzinfo=timezone.utc)
SYNC=r"\\?\F:\Users\casey\Sync Folder"
FILES=((101,801,"Budget Draft.xlsx","morning.png",321),(102,802,"Research.pptx","waves.mp3",654))


def journal(frn,parent,usn,seconds,mask,name,path="data/endpoint/a.json"):
    return {"_source_path":path,"timestamp":(ZERO+timedelta(seconds=seconds)).isoformat(),
            "file_reference":frn,"parent_file_reference":parent,"usn":usn,"reason_mask":mask,
            "file_attributes":32,"file_name":name,"volume_id":"volume-f"}


def line(seconds,activity):
    prefix=(ZERO+timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S,%f +0000 INFO pid=5510 ")
    return {"_source_path":"data/endpoint/cloud.log","raw_text":prefix+activity}


def fixture():
    samples={}; changes=[]
    for i,(src,dest,old,new,size) in enumerate(FILES):
        sample=lambda s: str(s)+str(i)
        samples[sample("old")]=journal(src,771,10+2*i,i,0x1000,old)
        samples[sample("new")]=journal(src,771,11+2*i,i,0x2000,new)
        samples[sample("stage")]=journal(dest,701,100+i,32,0x100,new)
        path=repr(SYNC+chr(92)+new)
        for kind,when in (("CREATE",32),("DELETE",82)):
            watch=(f"400:LocalWatcher common.aggregator:12 ----> Received event RawEvent({kind}, "
                   f"path=u{path}, time={(ZERO+timedelta(seconds=when)).timestamp()}, "
                   f"is_dir=False, ino={dest}L, size={size}L, parent_ino=701L, "
                   "is_cancelled=<Status.FALSE: 0>, backup=<Backup.NO_BACKUP_CONTENT: (False, False)>) None")
            samples[sample(kind.lower())]=line(when,watch)
        fields=f"ino={dest}, path=u{SYNC!r}, name=u{new!r}, parent_ino=701, is_folder=False, size={size}, is_cancelled=False"
        changes.append("ImmutableChange(Direction.UPLOAD, Action.CREATE, "+fields+")")
        samples[sample("removed")]=line(84,"443:Worker-2 common.workers:30 Worker successfully completed ["
                                              +"ImmutableChange(Direction.UPLOAD, Action.DELETE, "+fields+")]")
    samples["sent"]=line(34,"443:Worker-2 common.workers:30 Worker successfully completed ["+", ".join(changes)+"]")
    return samples


def annotations(records):
    rows=collect(reversed(records.items()),True)
    direct={r.ident:t for r in rows if r.review_role in {"ntfs-rename","cloud-client"}
            for t,_,why in r.corroborated_signals}
    cold={r.ident for r in rows if r.review_role=="cloud-client" and r.review_signals}
    return direct,cold


class NtfsCloudTest(unittest.TestCase):
    def test_full_volume_scoped_renames_and_distinct_destination_references(self):
        data=fixture()
        picks,cold=annotations(data)
        self.assertEqual(picks,{"old0":"TA0005","new0":"TA0005","old1":"TA0005","new1":"TA0005",
            "create0":"TA0009","create1":"TA0009","sent":"TA0010","delete0":"TA0005","delete1":"TA0005",
            "removed0":"TA0005","removed1":"TA0005"})
        self.assertFalse(cold)
        # Native USN V2 names and FILETIME retain the 64-bit reference, not only its MFT index.
        x=data["new0"]
        data["new0"]={"_source_path":x["_source_path"], "FileReferenceNumber":x["file_reference"],
                      "ParentFileReferenceNumber":x["parent_file_reference"],"USN":x["usn"],
                      "Reason":x["reason_mask"],"FileName":x["file_name"],"FileAttributes":32,
                      "TimeStamp":int(ZERO.timestamp()*10_000_000)+116444736000000000,"VolumeId":"volume-f"}
        self.assertEqual(annotations(data)[0],picks)

    def test_missing_identifiers_conflicting_volume_or_worker_direction_do_not_prove_transfer(self):
        for key,field,value in (("stage0","file_reference",901),("stage0","parent_file_reference",900),
                                ("new0","volume_id","different"),("new1","file_reference",102+(1<<48)),
                                ("new1","file_name","Research.mp3"),("old1","file_name","original.wav")):
            data=fixture();data[key][field]=value
            with self.subTest(change=(key,field,value)):
                self.assertNotIn("sent",annotations(data)[0])
        for previous,replacement in (("successfully completed","queued"),("Direction.UPLOAD","Direction.DOWNLOAD"),
                                     ("is_cancelled=False","is_cancelled=True"),("size=321","size=333"),
                                     ("pid=5510", "pid=8911")):
            data=fixture();data["sent"]["raw_text"]=data["sent"]["raw_text"].replace(previous,replacement)
            with self.subTest(change=replacement):
                self.assertNotIn("sent",annotations(data)[0])

    def test_ordinary_cloud_operations_and_unrelated_renames_never_become_confirmed_attack_rows(self):
        data=fixture()
        for k in ("old0","old1","new0","new1","stage0","stage1"):data.pop(k)
        picks,cold=annotations(data)
        self.assertFalse(picks)
        self.assertEqual(cold,{"create0","create1","sent","delete0","delete1","removed0","removed1"})
        data.pop("removed0")
        self.assertEqual(annotations(data),({},set()))
        data=fixture()
        data["new0"]["file_name"]="another-picture.png"
        data["new1"]["file_name"]="another-track.mp3"
        self.assertEqual(set(annotations(data)[0]),{"old0","new0","old1","new1"})

    def test_journal_collisions_prevent_attribution(self):
        data=fixture()
        data["second-volume"]={**data["stage0"],"volume_id":"different-volume"}
        self.assertNotIn("sent",annotations(data)[0])
        data=fixture()
        data["duplicate-sequence"]={**data["old0"],"file_reference":7001}
        self.assertNotIn("old0",annotations(data)[0])
        self.assertNotIn("sent",annotations(data)[0])

    def test_cdrom_lock_needs_linked_staging_and_carries_no_transfer_tactic(self):
        data=fixture()
        lock=record(133,{"Data":r"\Device\CdRom3"},provider="cdrom",channel="System")
        lock["_source_path"]="data/endpoint/system.xml"
        lock["raw_text"]=lock["raw_text"].replace("2025-01-12T09:32:01Z",(ZERO+timedelta(seconds=400)).isoformat())
        data["device"]=lock
        def reviewed():
            return [r for r in collect(data.items(),True) if r.review_role=="optical-device"]
        self.assertFalse(reviewed())
        data["burn-folder"]={**journal(300,21,600,200,0x8000,"Burn"),"file_attributes":19}
        data["staged-a"]=journal(301,300,601,215,0x100,"morning.png")
        data["staged-b"]=journal(302,300,602,215,0x100,"playlist.txt")
        self.assertEqual([r.ident for r in reviewed()],["device"])
        self.assertFalse(reviewed()[0].corroborated_signals)
        self.assertEqual(reviewed()[0].review_signals[0][0],"")
        data["staged-a"]["file_name"]="photo.jpg"
        self.assertFalse(reviewed())

if __name__=="__main__":
    unittest.main()
