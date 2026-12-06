import unittest
from unittest.mock import patch
from ssh_brute_force_detector.dialogs import form,edit_value
from ssh_brute_force_detector.presentation import menu_frame,dashboard_frame
from ssh_brute_force_detector.config import Config


class Keys:
    KEY_BACKSPACE=263;KEY_DC=330;KEY_LEFT=260;KEY_RIGHT=261;KEY_HOME=262;KEY_END=360
    KEY_UP=259;KEY_DOWN=258;KEY_BTAB=353;KEY_ENTER=343
    error=RuntimeError
    @staticmethod
    def curs_set(n):pass


class Screen:
    def __init__(self,keys):self.keys=iter(keys)
    def getmaxyx(self):return 30,110
    def getch(self):return next(self.keys)
    def move(self,*args):pass
    def timeout(self,*args):pass


class DialogTests(unittest.TestCase):
    def test_cursor_editing_and_control_character_rejection(self):
        self.assertEqual(edit_value('ac',1,ord('b'),Keys),('abc',2))
        self.assertEqual(edit_value('abc',2,Keys.KEY_BACKSPACE,Keys),('ac',1))
        self.assertEqual(edit_value('abc',1,Keys.KEY_DC,Keys),('ac',1))
        self.assertEqual(edit_value('abc',3,21,Keys),('',0))
        self.assertEqual(edit_value('a',1,1,Keys),('a',1))
        self.assertEqual(edit_value('abc',3,ord('x'),Keys,limit=3),('abc',3))

    def test_cancel_never_submits(self):
        calls=[]
        with patch('ssh_brute_force_detector.dialogs.paint'):
            result=form(Screen([ord('x'),27]),Keys,{},'New profile',[('path','Path','')],on_submit=lambda x:calls.append(x))
        self.assertIsNone(result);self.assertEqual(calls,[])

    def test_validation_error_preserves_then_corrects_input(self):
        submitted=[];frames=[]
        def save(values):
            submitted.append(dict(values))
            if values['n']!='5':raise ValueError('Threshold must be 5')
            return values['n']
        keys=[10,10,Keys.KEY_UP,21,ord('5'),10,10]
        with patch('ssh_brute_force_detector.dialogs.paint',side_effect=lambda screen,spans,*args:frames.extend(spans)):
            result=form(Screen(keys),Keys,{},'Rule',[('n','Threshold','0')],on_submit=save)
        self.assertEqual(result,'5')
        self.assertEqual(submitted,[{'n':'0'},{'n':'5'}])
        self.assertTrue(any('Threshold must be 5' in row[2] for row in frames))

    def test_long_form_scroll_and_default_values(self):
        fields=[(str(i),'Field '+str(i),str(i)) for i in range(12)]
        with patch('ssh_brute_force_detector.dialogs.paint'):
            result=form(Screen([10]*13),Keys,{},'Settings',fields)
        self.assertEqual(result,{str(i):str(i) for i in range(12)})

    def test_resize_keeps_entered_values(self):
        class ResizingScreen(Screen):
            sizes=iter([(30,110),(10,30),(30,110),(30,110),(30,110)])
            def getmaxyx(self):return next(self.sizes,(30,110))
        with patch('ssh_brute_force_detector.dialogs.paint'):
            result=form(ResizingScreen([ord('x'),-1,10,10]),Keys,{},'Input',[('v','Value','')])
        self.assertEqual(result,{'v':'x'})

    def test_version_not_rendered(self):
        frames=menu_frame(130,40,'99.9.9','profile.toml')
        frames+=dashboard_frame(130,40,'99.9.9',Config(),None,-1,'',[])
        self.assertNotIn('99.9.9',' '.join(row[2] for row in frames))

    def test_ui_module_has_no_shell_input_calls(self):
        import ast,inspect
        from ssh_brute_force_detector import terminal
        tree=ast.parse(inspect.getsource(terminal))
        calls=[node for node in ast.walk(tree) if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='input']
        self.assertEqual(calls,[])
