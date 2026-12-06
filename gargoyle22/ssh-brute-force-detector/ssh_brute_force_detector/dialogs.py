"""Forms and messages that never leave the curses application."""
import textwrap
from .presentation import Layout, paint, safe


def edit_value(value, cursor, key, curses, limit=1024):
    """Pure single-line editor; control characters cannot enter field values."""
    cursor=max(0,min(cursor,len(value)))
    if key in (curses.KEY_BACKSPACE,127,8):
        return (value[:cursor-1]+value[cursor:],cursor-1) if cursor else (value,cursor)
    if key==curses.KEY_DC:return value[:cursor]+value[cursor+1:],cursor
    if key==curses.KEY_LEFT:return value,max(0,cursor-1)
    if key==curses.KEY_RIGHT:return value,min(len(value),cursor+1)
    if key==curses.KEY_HOME:return value,0
    if key==curses.KEY_END:return value,len(value)
    if key==21:return '',0  # Ctrl+U
    if 32<=key<=126 and len(value)<limit:
        return value[:cursor]+chr(key)+value[cursor:],cursor+1
    return value,cursor


def form(screen,curses,roles,title,fields,*,submit='Save',hint='',on_submit=None):
    """fields are (key,label,default); validation errors retain all entered values."""
    values={key:str(default) for key,label,default in fields}
    positions={key:len(values[key]) for key,label,default in fields}
    selected=0
    error=''
    screen.timeout(200)
    try:
        while True:
            h,w=screen.getmaxyx()
            f=Layout(w,h)
            if w<80 or h<24:
                f.text(0,0,'Enlarge terminal to 80 x 24. Esc cancels; your input is preserved.','accent')
                paint(screen,f.spans,roles,curses)
                if screen.getch()==27:return None
                continue
            bw=min(92,w-4);x=(w-bw)//2
            f.box(1,x,h-3,bw,title)
            f.wrapped(3,x+2,hint,bw-4,2,'muted')
            visible=max(1,(h-12)//2)
            start=max(0,min(selected,len(fields)-1)-visible+1)
            cursor_location=None
            for i,(name,label,default) in enumerate(fields[start:start+visible],start):
                y=6+(i-start)*2
                f.text(y,x+2,safe(label),'accent' if i==selected else 'panel',bw-4)
                field_width=bw-6
                pos=positions[name]
                shift=max(0,pos-field_width+1) if i==selected else 0
                displayed=safe(values[name][shift:shift+field_width])
                f.text(y+1,x+2,' '+displayed.ljust(field_width)+' ','selected' if i==selected else 'head',bw-4)
                if i==selected:cursor_location=(y+1,x+3+pos-shift)
            f.text(h-6,x+2,'[ '+submit+' ]','selected' if selected==len(fields) else 'accent',bw-4)
            f.text(h-5,x+2,safe(error),'bad',bw-4)
            f.text(h-4,x+2,'Tab / Up / Down: fields   Enter: next / submit   Ctrl+U: clear   Esc: cancel','muted',bw-4)
            paint(screen,f.spans,roles,curses)
            try:
                curses.curs_set(1 if cursor_location else 0)
                if cursor_location:screen.move(*cursor_location)
            except curses.error:pass
            key=screen.getch()
            if key==27:return None
            if key in (9,curses.KEY_DOWN):selected=(selected+1)%(len(fields)+1)
            elif key in (curses.KEY_BTAB,curses.KEY_UP):selected=(selected-1)%(len(fields)+1)
            elif key in (10,13,curses.KEY_ENTER):
                if selected<len(fields):selected+=1
                else:
                    try:return on_submit(values) if on_submit else values
                    except (OSError,ValueError,RuntimeError) as exc:error=safe(exc)
            elif selected<len(fields):
                name=fields[selected][0]
                values[name],positions[name]=edit_value(values[name],positions[name],key,curses)
    finally:
        try:curses.curs_set(0)
        except curses.error:pass
        screen.timeout(300)


def message(screen,curses,roles,title,text):
    offset=0
    while True:
        h,w=screen.getmaxyx()
        bw=max(10,min(100,w-4));x=max(0,(w-bw)//2)
        lines=[]
        for paragraph in str(text).splitlines():
            lines.extend(textwrap.wrap(safe(paragraph),max(1,bw-4)) or [''])
        f=Layout(w,h)
        f.box(1,x,max(3,h-3),bw,title)
        visible=max(1,h-8)
        offset=min(offset,max(0,len(lines)-visible))
        for i,line in enumerate(lines[offset:offset+visible]):f.text(3+i,x+2,line,'panel',bw-4)
        f.text(h-3,x+2,'Enter / Esc: close   Up / Down: scroll','accent',bw-4)
        paint(screen,f.spans,roles,curses)
        key=screen.getch()
        if key in (10,13,27,ord('q'),ord('Q')):return
        if key==curses.KEY_DOWN:offset+=1
        elif key==curses.KEY_UP:offset=max(0,offset-1)


def busy(screen,curses,roles,title):
    h,w=screen.getmaxyx();f=Layout(w,h)
    f.box(max(0,h//2-2),2,5,max(4,w-4),title)
    f.text(h//2,4,'Please wait...','accent',max(1,w-8))
    paint(screen,f.spans,roles,curses)
