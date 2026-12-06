"""Gargoyle22 terminal layout. Pure cell spans also support deterministic previews."""
from collections import Counter
from datetime import datetime, timezone
import math
import textwrap

BRAND = 'GARGOYLE22'
TAGLINE = 'SSH DEFENSE CONSOLE'
# 256-color foreground/background; all semantic states also have text labels.
PALETTE = {
    'base': (253, 234), 'muted': (245, 234), 'accent': (80, 234),
    'title': (255, 234), 'panel': (252, 235), 'border': (60, 235),
    'good': (84, 235), 'warn': (221, 235), 'bad': (203, 235),
    'violet': (141, 235), 'selected': (16, 80), 'head': (80, 236),
}
RGB = {
    'base': ('#dadada','#1c1c1c'), 'muted': ('#8a8a8a','#1c1c1c'),
    'accent': ('#5fd7d7','#1c1c1c'), 'title': ('#eeeeee','#1c1c1c'),
    'panel': ('#d0d0d0','#262626'), 'border': ('#5f5f87','#262626'),
    'good': ('#5fff87','#262626'), 'warn': ('#ffd75f','#262626'),
    'bad': ('#ff5f5f','#262626'), 'violet': ('#af87ff','#262626'),
    'selected': ('#000000','#5fd7d7'), 'head': ('#5fd7d7','#303030'),
}


def safe(value):
    return ''.join(c if 32 <= ord(c) < 127 else '?' for c in str(value))


def clip(value, width):
    value=safe(value)
    return value if len(value)<=width else value[:max(0,width-3)]+'...'


def utc(value):
    return datetime.fromtimestamp(value,timezone.utc).strftime('%H:%M:%S')


class Layout:
    def __init__(self,width,height):
        self.width,self.height=width,height
        self.spans=[]

    def text(self,y,x,value,role='panel',width=None):
        if y<0 or y>=self.height or x>=self.width:return
        width=min(self.width-x, width if width is not None else self.width-x)
        if width>0:self.spans.append((y,x,str(value)[:width],role))

    def box(self,y,x,h,w,title='',role='border'):
        if h<2 or w<3:return
        for row in range(y+1,y+h-1):self.text(row,x,'│'+' '*(w-2)+'│',role,w)
        self.text(y,x,'╭'+'─'*(w-2)+'╮',role,w)
        self.text(y+h-1,x,'╰'+'─'*(w-2)+'╯',role,w)
        if title:self.text(y,x+2,' '+clip(title,w-6)+' ',role,w-4)

    def wrapped(self,y,x,text,width,limit,role='panel'):
        lines=textwrap.wrap(safe(text),width=max(1,width),replace_whitespace=False) or ['']
        for i,line in enumerate(lines[:limit]):self.text(y+i,x,line,role,width)
        return len(lines[:limit])


def activity(data):
    """Derived only from the loaded 200-event sample, never a fabricated rate."""
    events=data.get('events',[])
    counts=Counter(r['ip'] for r in events if r['result']=='failure' and r['disposition']=='counted')
    buckets=[0]*10
    for row in events:
        age=data['at']-row['timestamp']
        if row['result']=='failure' and 0<=age<600:
            buckets[9-int(age//60)]+=1
    return counts,buckets


def menu_frame(width,height,version,config_path,selected=0,notice=''):
    f=Layout(width,height)
    if width<80 or height<24:
        f.text(0,0,'Gargoyle22: enlarge terminal to at least 80 x 24. Q exits.','accent')
        return f.spans
    x=max(2,(width-102)//2);w=min(102,width-4)
    f.text(1,x,'Gargoyle22','accent')
    f.text(2,x,'SSH security','muted')
    f.box(4,x,4,w,'ACTIVE PROFILE')
    f.text(5,x+2,clip(config_path or 'No profile selected. Create a lab or run setup.',w-4),'panel')
    f.text(6,x+2,'Select an action to begin.','muted',w-4)
    options=[('1','New profile','Configure logs, detection rules and trusted addresses.'),
             ('2','Open dashboard','View a running monitor or saved activity.'),
             ('3','Start dry-run','Detect suspicious logins without blocking.'),
             ('4','Start protection','Enable temporary firewall bans.'),
             ('5','Check profile','Verify configuration and log access.'),
             ('6','Create demo','Try the dashboard with synthetic events.'),
             ('7','Open profile','Choose an existing configuration.')]
    f.box(9,x,11,w,'OPERATIONS')
    for i,(key,title,desc) in enumerate(options):
        role='selected' if selected==i else ('warn' if key=='4' else 'panel')
        value=f' {key}  {title:<23} {desc}'
        f.text(10+i,x+2,clip(value,w-4).ljust(w-4),role,w-4)
    f.text(18,x+2,'UP / DOWN select    ENTER open    1-7 shortcut    Q quit','muted',w-4)
    if notice:f.wrapped(20,x,notice,w, max(1,height-23),'accent')
    else:f.text(20,x,'New here? Create a demo, then start a dry-run.','muted',w)
    return f.spans


def dashboard_frame(width,height,version,config,data,tab,header,rows,offset=0,query='',paused=False,error='',notice='',owned=None):
    f=Layout(width,height)
    if width<80 or height<24:
        f.text(0,0,'Gargoyle22: enlarge terminal to at least 80 x 24. Q exits.','accent')
        return f.spans
    f.text(0,2,'Gargoyle22','accent')
    f.text(1,2,'Paused' if paused else 'Dashboard / SSH defense','muted')
    mode=data.get('mode','unknown') if data else 'unknown'
    health=data.get('monitor_state','waiting for database') if data else 'waiting for database'
    if owned is not None:health+=' | '+('session running' if owned=='running' else 'MONITOR EXITED '+owned)
    f.text(2,2,clip(mode.upper()+'  /  '+health,width-4),'warn' if error or 'STALE' in health else 'accent')
    c=data.get('counters',{}) if data else {}
    stats=[('EVENTS',data.get('events_retained',0) if data else 0,'accent'),
           ('DETECTIONS',c.get('detections',0),'warn'),
           ('SIMULATED BANS' if mode=='dry-run' else 'STORED BANS',data.get('current_bans',0) if data else 0,'violet'),
           ('PENDING / FAILED',data.get('pending_actions',0) if data else 0,'bad')]
    cw=(width-5)//4
    for i,(label,value,role) in enumerate(stats):
        x=1+i*(cw+1)
        f.box(4,x,4,cw,label)
        f.text(5,x+2,str(value),role,cw-4)
        sub=['recorded logins','rule matches','unexpired records','action queue'][i]
        f.text(6,x+2,clip(sub,cw-4),'muted',cw-4)
    labels=['0 Overview','1 Events','2 Bans','3 Actions','4 System'];x=2
    for i,label in enumerate(labels):
        selected=(tab==i-1)
        value=' '+label+' '
        f.text(9,x,value,'selected' if selected else 'muted');x+=len(value)+1
    age=data.get('heartbeat_age') if data else None
    f.text(10,2,clip(f'Rule {config.threshold}/{config.window_seconds}s  |  Ban {config.ban_seconds}s  |  Heartbeat {round(age,1) if age is not None else "?"}s  |  UTC {utc(data["at"]) if data else "--:--:--"}',width-4),'muted')
    bottom=height-5
    if tab==-1:
        split=width>=110
        available=max(5,bottom-12)
        leftw=(width-5)*2//3 if split else width-2
        f.box(12,1,available,leftw,'Recent events')
        f.text(13,3,'TIME UTC  RESULT    SOURCE','head',leftw-4)
        events=data.get('events',[]) if data else []
        for i,row in enumerate(events[:max(0,available-4)]):
            value=utc(row['timestamp'])+'  '+row['result'].ljust(8)+'  '+row['ip']+' / '+row.get('disposition','')
            f.text(14+i,3,clip(value,leftw-4),'good' if row['result']=='success' else 'panel',leftw-4)
        if not events:f.text(15,3,'No events yet. New logins will appear here.','muted',leftw-4)
        if split:
            x=leftw+2;rw=width-x-1
            # Overview gives context without presenting stored records as live firewall proof.
            source_h=min(10,max(5,available//2)) if available>=12 else 0
            if source_h:
                f.box(12,x,source_h,rw,'Sources / loaded event sample')
                counts,_=activity(data) if data else ({},[])
                top=counts.most_common(source_h-3) if counts else []
                for index,(ip,count) in enumerate(top):
                    f.text(14+index,x+2,clip(f'{count:>3} failures  {ip}',rw-4),'warn',rw-4)
                if not top:f.text(14,x+2,'No counted failures in sample.','muted',rw-4)
            action_top=12+source_h
            f.box(action_top,x,available-source_h,rw,'Recent actions')
            y=action_top+2
            for row in (data.get('actions',[]) if data else [])[:max(1,(available-4)//3)]:
                if y+1>=bottom-1:break
                f.text(y,x+2,clip(row['operation']+' / '+row['status'],rw-4),'violet',rw-4)
                f.text(y+1,x+2,clip(row['ip'] or '-',rw-4),'panel',rw-4)
                y+=3
            if y==action_top+2:f.text(y,x+2,'No actions yet.','muted',rw-4)
    else:
        sidebar=width>=126
        contentw=width-36 if sidebar else width-2
        f.box(12,1,bottom-12,contentw,labels[tab+1].split(' ',1)[1].upper()+' / latest 200')
        f.text(13,3,clip(header,contentw-4).ljust(contentw-4),'head',contentw-4)
        visible=max(1,bottom-16)
        for i,row in enumerate(rows[offset:offset+visible]):
            role='selected' if i==0 else ('bad' if 'failure' in row or 'failed' in row else 'good' if 'success' in row else 'panel')
            f.text(14+i,3,clip(row,contentw-4).ljust(contentw-4),role,contentw-4)
        if not rows:f.text(15,3,'No matching records. Waiting for new evidence.','muted',contentw-4)
        if sidebar:
            x=width-34
            f.box(12,x,bottom-12,33,'CONTEXT')
            lines=[('PROFILE',config.source.upper()),('FILTER',query or 'All records'),('PARSE ERRORS',str(c.get('parse_errors',0))),('VIEW',f'{min(len(rows),offset+1) if rows else 0} / {len(rows)} rows'),('RECORD DETAILS','ENTER expands the selected row.')]
            y=14
            for label,value in lines:
                if y+2>=bottom:break
                f.text(y,x+2,label,'accent',29)
                used=f.wrapped(y+1,x+2,value,29,min(2,bottom-y-2));y+=used+2
    f.text(height-5,2,clip(error or notice or ('Filter: '+query if query else ''),width-4),'warn' if error else 'accent')
    f.text(height-3,2,'0-4 views   / filter   Enter details   U unblock   E export   H help   Q back','title',width-4)
    f.text(height-2,2,'Session monitor stops when you leave.' if owned is not None else 'Viewing stored activity. Existing monitor stays running.','muted',width-4)
    return f.spans


def apply_theme(curses,screen):
    roles={key:0 for key in PALETTE}
    if curses.has_colors():
        curses.start_color()
        for i,(key,(fg,bg)) in enumerate(PALETTE.items(),1):
            if i>=curses.COLOR_PAIRS:break
            if curses.COLORS<256:
                fg={'accent':6,'good':2,'warn':3,'bad':1,'violet':5,'muted':7,'selected':0}.get(key,7)
                bg=6 if key=='selected' else 0
            try:
                curses.init_pair(i,fg,bg);roles[key]=curses.color_pair(i)
            except curses.error:pass
    for key in ('title','accent','selected'):roles[key]|=curses.A_BOLD
    screen.bkgd(' ',roles['base'])
    return roles


def paint(screen,spans,roles,curses):
    screen.erase()
    for y,x,text,role in spans:
        try:screen.addstr(y,x,text,roles.get(role,0))
        except (curses.error,UnicodeError):pass
    screen.refresh()
