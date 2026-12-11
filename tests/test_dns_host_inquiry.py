import json
from concurrent.futures import ThreadPoolExecutor
from time import monotonic
import unittest

from oxmole.detection import collect,predict
from oxmole.dns_host_inquiry import DnsHostInquiry, same_question, allowed_finding, _reverse
from oxmole.event import normalize
from oxmole.investigator import EvidenceReview, investigate

def fixture():
    records=[]
    def flow(uid,t,orig_port,dest,dest_port,reply,data=None):
        r={'_source_path':'data/first/conn.json','ts':t,'uid':uid,'id.orig_h':'192.0.2.202',
           'id.orig_p':orig_port,'id.resp_h':dest,'id.resp_p':dest_port,'proto':'udp','orig_pkts':1,
           'resp_pkts':int(reply),'history':'Dd' if reply else 'D','conn_state':'SF' if reply else 'S0',
           'missed_bytes':0,'local_orig':False,'local_resp':True}
        if reply:r.update(duration=.01,orig_bytes=32,resp_bytes=16)
        if data:r.update(data)
        return r
    target='203.0.113.42'
    resolver='198.51.100.14'
    for uid,t,port,kind,number,query,ans,aa in (
        ('First',1000,45000,'PTR',12,'42.113.0.203.in-addr.arpa',['Test-Host.Example.'],True),
        ('Second',1001,45001,'HINFO',13,'test-host.example',[],False)):
        c=flow(uid,t,port,resolver,53,True,{'service':'dns'})
        d={k:v for k,v in c.items() if k in ('ts','uid','id.orig_h','id.orig_p','id.resp_h','id.resp_p','proto')}
        d.update(_source_path='data/first/dns.json',qclass=1,qclass_name='C_INTERNET',qtype_name=kind,qtype=number,
                 trans_id=port,rcode=0,rcode_name='NOERROR',AA=aa,TC=False,rejected=False,query=query,answers=ans)
        records.extend([(uid+'-dns',d),(uid+'-conn',c)])
    records.extend([('reply',flow('Y',1050,49000,target,12000,True)),('silent',flow('N',1052,49001,target,12001,False))])
    return records

def changes(items,ids,fields):
    return [(k,{**r,**fields} if k in ids else r) for k,r in items]

def evidence(data):
    d=DnsHostInquiry()
    for ident,r in data:d.feed(ident,normalize(r),r)
    return d.sequences()

class NativeInquiry(unittest.TestCase):
    def test_normal_investigator_accepts_only_two_complete_cited_rounds(self):
        rows=collect(fixture(),review_context=True)
        static=predict([r for r in rows if not r.review_only])
        class Responses:
            def __init__(self,mode):
                self.mode=mode
            def review(self,_,packet,**opts):
                f=json.loads(packet)
                events=f['events'];by={e['id']:e for e in events};findings=[]
                if self.mode=='screen-only' and f['phase']=='final':
                    return {'findings':[]}
                for e in events:
                    related=e.get('action_context',[])
                    independent=[v for v in related if by[v].get('context',{}).get('role')=='dns-host-information-question']
                    later=[v for v in related if by[v].get('context',{}).get('role')=='dns-host-information-service-context']
                    if not independent or not later:continue
                    support=[independent[0],later[0]]
                    if self.mode=='missing-question':support=support[1:]
                    findings.append({'id':e['id'],'tactic':'TA0001' if self.mode=='wrong' else 'TA0043',
                                     'confidence':'high','support':support})
                return {'findings':findings,'queries':[]}
        with ThreadPoolExecutor(4) as pool:
            for mode in ('complete','screen-only','wrong','missing-question'):
                out,_=investigate(rows,static,Responses(mode),monotonic()+40,pool,False,None)
                self.assertEqual(set(out['physical_id_set']),
                                 {'First-dns','First-conn','Second-dns','Second-conn'} if mode=='complete' else set(),mode)

    def test_source_evidence_aliases_and_nonexecution(self):
        rec=fixture()
        self.assertEqual(len(evidence(rec)),1)
        self.assertEqual(len(evidence(rec[::-1])),1)
        candidate=collect(rec,review_context=True)
        rows={r.ident:r for r in candidate}
        self.assertTrue(same_question(rows['Second-dns'],rows['Second-conn']))
        self.assertFalse(same_question(rows['First-dns'],rows['Second-conn']))
        rev=EvidenceReview(candidate,{'physical_id_set':[],'ta_physical_ids':{}})
        idx={r.ident:i for i,r in enumerate(rev.rows)}
        self.assertFalse(rev.supports(idx['Second-dns'],idx['Second-conn'],'zeek'))
        self.assertEqual(rev.neighbors(idx['Second-dns'])[idx['Second-conn']],'same-dns-transaction')
        self.assertTrue(rev.supports(idx['Second-dns'],idx['First-dns'],'verified-action-context'))
        self.assertTrue(allowed_finding(rows['Second-dns'],'TA0043',[rows['First-dns'],rows['reply']]))
        self.assertFalse(allowed_finding(rows['Second-dns'],'TA0001',[rows['First-dns'],rows['reply']]))
        self.assertFalse(allowed_finding(rows['Second-dns'],'TA0043',[rows['Second-conn'],rows['reply']]))
        self.assertFalse(allowed_finding(rows['reply'],'TA0043',[rows['First-dns'],rows['Second-dns']]))
        for r in candidate:
            self.assertFalse(r.direct_facts)
            self.assertFalse(r.corroborated_signals)
            for token in ['test-host','192.0.2','203.0.113']:
                self.assertNotIn(token,str(r.review_activity))
        self.assertIn('No answer values',str(rows['Second-dns'].review_activity))
        self.assertFalse(predict(collect(rec))['physical_id_set'])
        self.assertFalse(predict([r for r in candidate if not r.review_only])['physical_id_set'])

    def test_required_native_fields_and_temporal_boundaries(self):
        rec=fixture()
        for ids,p in [
            (['First-dns'],{'AA':False}),(['First-dns'],{'answers':['one.example','test-host.example']}),
            (['First-dns'],{'query':'042.113.0.203.in-addr.arpa'}),
            (['Second-dns'],{'query':'other-test-host.example'}),(['Second-dns'],{'qtype':255}),
            (['Second-dns'],{'TC':True}),(['Second-dns'],{'rcode':3,'rcode_name':'NXDOMAIN'}),
            (['First-conn'],{'duration':1.5}),(['First-conn'],{'orig_pkts':2}),(['First-conn'],{'missed_bytes':1}),
            (['Second-conn'],{'local_orig':True}),(['Second-conn'],{'local_resp':None}),
            (['Second-dns'],{'id.orig_p':45100}),(['Second-dns'],{'sensor':'tap-two'}),
            (['silent'],{'id.resp_p':12000}),(['silent'],{'uid':'Second'}),
            (['reply'],{'id.resp_h':'203.0.113.43'}),(['silent'],{'id.orig_h':'192.0.2.5'}),
            (['reply','silent'],{'ts':900}),(['reply','silent'],{'ts':4800})]:
            with self.subTest(changed=ids,fields=tuple(p)):
                self.assertFalse(evidence(changes(rec,ids,p)))
        self.assertEqual(_reverse('1.'+'0.'*30+'2.ip6.arpa'),'2000::1')

    def test_ordinary_queries_inventory_and_known_polling(self):
        rec=fixture()
        for subset in (rec[:2],rec[2:4],rec[:4],rec[4:],rec[:-1]):
            self.assertFalse(evidence(subset))
        # ISC BIND v9.20.0 cacheclean/ns1/example.db line 743, SHA256 378482f13c7f74e541f4bab589d323fa32287c17c68db22b5d3e89452f24d6d6.
        # Public ISC test-zone RDATA used to build a harmless synthetic management lookup.
        returned=changes(rec,['Second-dns'],{'answers':['"Firewall" "Gateway"']})
        self.assertFalse(evidence(returned[:4]))
        internal=[(k,{**r,'local_orig':True} if k.endswith('conn') or k in ('reply','silent') else r) for k,r in returned]
        self.assertFalse(evidence(internal))
        before=[('old-'+k,{**r,'uid':'prior'+r['uid'],'ts':900}) for k,r in rec if k in ('reply','silent')]
        self.assertFalse(evidence(rec+before))
        periodic=[('next'+str(n)+k,{**r,'uid':str(n)+r['uid'],'ts':r['ts']+120*n}) for k,r in rec if k in ('reply','silent') for n in (1,2)]
        self.assertFalse(evidence(rec+periodic))
        # Authorized inventory can match every observed fact. The normal entry must abstain statically.
        self.assertTrue(evidence(returned))
        self.assertFalse(predict(collect(returned))['physical_id_set'])

    def test_duplicate_uid_and_multiple_dns_types_cannot_corroborate_each_other(self):
        rec=fixture()
        duplicate=[('zz-other',dict(rec[2][1]))]
        self.assertEqual(len(evidence(rec+duplicate)),1)
        conflict=[('other',{**rec[2][1],'qtype':1,'qtype_name':'A'})]
        self.assertFalse(evidence(conflict+rec))
        self.assertFalse(evidence(rec+conflict))
        self.assertFalse(evidence(rec+[('redefined',{**rec[1][1],'duration':.1})]))

if __name__=='__main__':
    unittest.main()
