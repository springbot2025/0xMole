from datetime import datetime,timezone
import json
import unittest

from oxmole.detection import collect,predict


def rfc(mid,folder,person,peer,day,text=None,files=None,parent=None):
    message={'_source_path':'data/station/mail.json','mailbox':folder,'mailbox_path':'Profiles/test42/Mail/local/'+folder,
             'Date':f'Thu, {day:02d} Dec 2021 12:00:00 +0000','From':person,'To':peer,'Message-ID':mid,
             'Subject':'private-subject-do-not-forward','text_lines':text or [],'attachment_metadata':files or []}
    if parent:message['In-Reply-To']=parent
    return message


A='desk@research.invalid'; B='remote@peer.invalid'
ID='<FirstToken@research.invalid>'
FILE={'filename':'private-recipient-name.zip','content_type':'application/zip','bytes':741}

def sequence():
    return {'original':rfc(ID,'Sent',A,B,2,['Please erase these messages.','Private feature text.']),
            'reply':rfc('<Second@peer.invalid>','Inbox',B,A,3,parent=ID),
            'attachment':rfc('<Third@research.invalid>','Sent',A,B,4,files=[FILE])}

def review(data):
    return {r.ident:r for r in collect(data.items(),True) if r.review_role=='mail-evidence'}

class MailboxEvidenceTest(unittest.TestCase):
    def test_native_reply_support_and_distinct_unthreaded_attachment(self):
        data=sequence(); rows=review(data)
        self.assertEqual(set(rows),set(data))
        self.assertEqual(rows['original'].witnesses,('reply',))
        self.assertEqual(rows['reply'].witnesses,('original',))
        self.assertFalse(rows['attachment'].witnesses)
        self.assertFalse(rows['attachment'].direct_facts)
        self.assertIn('ZIP archive',rows['attachment'].activity[1])
        self.assertIn(('arguments','Please erase these messages'),rows['original'].direct_facts)
        self.assertEqual(predict(collect(data.items()))['physical_id_set'],[])
        visible=json.dumps([r.activity+r.review_group+(r.review_note,str(r.direct_facts)) for r in rows.values()])
        for token in (A,B,'private-subject','private-recipient','Private feature text','FirstToken','Profiles/test42'):
            self.assertNotIn(token,visible)

    def test_noise_duplicate_mail_in_disjoint_profiles_and_subject_collision(self):
        for field,value in [('In-Reply-To','<firsttoken@research.invalid>'),('To','other@site.invalid'),
                     ('mailbox_path','Profiles/OTHER/Mail/local/Inbox'),('Date','Tue, 01 Dec 2020 12:00:00 +0000'),
                     ('References','<Mismatch@peer.invalid>')]:
            with self.subTest(field=field):
                items=sequence();items['reply'][field]=value
                self.assertFalse(review(items)['original'].witnesses)
        items=sequence();items['duplicate']={**items['original'],'From':'alternate@peer.invalid'}
        self.assertEqual(review(items),{})
        for body in (['Please do not delete this email.'],['Never erase these messages.'],
                     ['Confidentiality notice: Please delete these messages if they were received in error.'],
                     ['Thanks.','--','Please delete this email.'],['> Please delete this email.'],
                     ['Policy example: Please delete this email.']):
            data=sequence();data['original']['text_lines']=body
            self.assertEqual(review(data),{},body)
        data=sequence();data['original']['text_lines']=[]
        data['original']['Subject']='Ransom please delete this email'
        self.assertEqual(review(data),{})

    def test_graph_native_recipient_attachment_and_reply_metadata(self):
        graph=lambda a:{'emailAddress':{'name':'private label','address':a}}
        data={'one':{'_source_path':'data/station/exchange.json','internetMessageId':ID,'from':graph(A),
                     'toRecipients':[graph(B)],'sentDateTime':'2025-04-03T13:00:00Z','parentFolderId':'sentitems',
                     'body':{'contentType':'text','content':'Please destroy this correspondence.'},
                     'attachments':[{'@odata.type':'#microsoft.graph.fileAttachment','size':882,'name':'filename.pdf',
                                     'contentType':'application/pdf','contentBytes':'private-data'}]},
              'two':{'_source_path':'data/station/exchange.json','internetMessageId':'<Later@peer.invalid>',
                     'from':graph(B),'toRecipients':[graph(A)],'receivedDateTime':'2025-04-03T13:20:00Z','parentFolderId':'inbox',
                     'internetMessageHeaders':[{'name':'References','value':ID}]}}
        rows=review(data)
        self.assertEqual(rows['one'].witnesses,('two',))
        self.assertNotIn('object',dict(rows['one'].direct_facts))
        self.assertIn('PDF document',rows['one'].activity[1])
        data['one']['isDraft']=True
        self.assertEqual(review(data),{})
        data['one']['isDraft']=False
        data['one']['toRecipients'].append(graph('other@co.invalid'))
        self.assertEqual(review(data),{})

    def test_semantics_retains_only_literal_request_and_excludes_training_or_warning(self):
        for phrase in ('send us your one-time code','wire the funds to a different bank account'):
            with self.subTest(phrase=phrase):
                left=rfc('<Receipted@peer.invalid>','Inbox',B,A,3,['Please '+phrase+' PrivateText123.'])
                rows=review({'inbox':left})
                self.assertIn(('arguments',phrase),rows['inbox'].direct_facts)
                self.assertNotIn('PrivateText',str(rows['inbox']))
                left['text_lines']=['Never '+phrase+'.']
                self.assertEqual(review({'inbox':left}),{})

    def test_same_segment_context_only_exports_literal_terms(self):
        lines=['The competitor is interested; ', 'you name your price, and we will give you the details. ',
               'Please erase these messages, private-value-4812.']
        def check(body):
            rows=review({'mail':rfc(ID,'Sent',A,B,2,body,files=[FILE])})
            return dict(rows['mail'].direct_facts) if rows else {}
        facts=check(lines)
        self.assertEqual(facts['context'],'competitor | price')
        self.assertEqual(facts['arguments'],'Please erase these messages')
        self.assertNotIn('private-value',str(facts))
        for different_segment in ([lines[0],lines[1],'',lines[2]], [lines[0],lines[1].rstrip(),lines[2]],
                                  [lines[2],'> The competitor says you name your price.'],
                                  ['Please erase these messages.','','We will give you a price for proprietary parts.']):
            self.assertNotIn('context',check(different_segment))
        for body in (['Our NDA governs confidential pricing. You name the price. Please delete this email.'],
                     ['The job posting lists the salary range. Our competitor can see it. You name your price. Please delete this email.'],
                     ['We will give you the publicly available price for our competitor. Please delete this email.'],
                     ['The competitor will pay the price. Please do not delete this email.']):
            self.assertFalse(check(body),body)

    def test_zeek_delivery_requires_same_server_message_id_addresses_and_unique_transaction(self):
        data=sequence()
        data['original']['smtp_server_ip']='192.0.2.10'
        env={'_source_path':'data/tap/smtp.json','uid':'C87a','msg_id':ID,'ts':datetime(2021,12,2,12,tzinfo=timezone.utc).timestamp(),
             'trans_depth':1,'id.orig_h':'192.0.2.20','id.resp_h':'192.0.2.10','mailfrom':A,'rcptto':[B],
             'last_reply':'250 2.0.0 Accepted'}
        data['smtp']=env
        self.assertIn('smtp',review(data)['original'].witnesses)
        for field,value in [('last_reply','550 rejected'),('id.resp_h','192.0.2.30'),('rcptto',['other@site.invalid']),
                            ('msg_id','<firsttoken@research.invalid>'),('trans_depth',0),('ts',env['ts']+900)]:
            data['smtp']={**env,field:value}
            self.assertNotIn('smtp',review(data)['original'].witnesses,field)
        data['smtp']=env;data['duplicate-transaction']={**env,'msg_id':'<different@site.invalid>'}
        self.assertNotIn('smtp',review(data)['original'].witnesses)

if __name__=='__main__':unittest.main()
