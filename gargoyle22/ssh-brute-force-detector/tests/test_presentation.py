import unittest
from ssh_brute_force_detector.config import Config
from ssh_brute_force_detector.presentation import activity, dashboard_frame, menu_frame


class PresentationTests(unittest.TestCase):
    def data(self):
        return {'at':1000,'mode':'dry-run','monitor_state':'recent heartbeat','heartbeat_age':1,
                'events_retained':3,'current_bans':0,'pending_actions':0,'counters':{},'actions':[],
                'events':[{'ip':'192.0.2.1','result':'failure','disposition':'counted','timestamp':999},
                          {'ip':'192.0.2.2','result':'failure','disposition':'allowlisted','timestamp':940},
                          {'ip':'192.0.2.1','result':'success','disposition':'counted','timestamp':998}]}

    def test_sample_metrics_do_not_count_success_or_exempt_source(self):
        counts,buckets=activity(self.data())
        self.assertEqual(dict(counts),{'192.0.2.1':1})
        # Timeline explicitly represents all failure outcomes, including exempt ones.
        self.assertEqual(sum(buckets),2)
        self.assertEqual(buckets[-1],1)
        self.assertEqual(buckets[-2],1)

    def test_future_and_old_events_excluded_from_timeline(self):
        d=self.data()
        d['events'][0]['timestamp']=1001
        d['events'][1]['timestamp']=400
        self.assertEqual(sum(activity(d)[1]),0)

    def test_layout_bounds_at_supported_sizes(self):
        for width,height in [(80,24),(100,60),(105,30),(130,43),(180,50),(40,10)]:
            frames=[menu_frame(width,height,'0.4.1','/tmp/config.toml')]
            for tab in (-1,0,1,2,3):
                frames.append(dashboard_frame(width,height,'0.4.1',Config(),self.data(),tab,'HEADER',['row']*200))
            for spans in frames:
                for y,x,text,role in spans:
                    self.assertGreaterEqual(x,0);self.assertGreaterEqual(y,0)
                    self.assertLess(y,height);self.assertLessEqual(x+len(text),width)

    def test_no_terminal_control_sequences_in_menu_or_overview(self):
        d=self.data();d['events'][0]['ip']='\x1b[2Jbad\n'
        spans=menu_frame(130,43,'0.4.1','\x1b[2Jconfig',notice='\x1b[2Jnotice')
        spans+=dashboard_frame(130,43,'0.4.1',Config(),d,-1,'',[])
        for _,_,text,_ in spans:
            self.assertNotIn('\x1b',text);self.assertNotIn('\n',text)

    def test_zero_data_is_not_fabricated_activity(self):
        spans=dashboard_frame(130,43,'0.4.1',Config(),None,-1,'',[])
        content=' '.join(row[2] for row in spans)
        self.assertIn('No events yet',content)
        self.assertIn('waiting for database',content)
        self.assertNotIn('0.4.1',content)
