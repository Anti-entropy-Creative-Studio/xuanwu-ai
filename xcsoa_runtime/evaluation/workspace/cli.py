"""Terminal capture cards, interactive events and public scenario replay."""
import argparse, concurrent.futures, json, time
from xcsoa_runtime.evaluation.workspace.scenarios import make
from xcsoa_runtime.evaluation.workspace.scenarios import suite
from xcsoa_runtime.model_provider.provider import NativeProvider


def monitor_controller(ctl,pool,done,*,on_rows,interval=.2):
    """The original Host monitor, shared by CLI and isolated Host acceptance."""
    seen=0;last=time.monotonic()
    while not done.wait(interval):
        now=time.monotonic();ready=ctl.tick(now-last);last=now
        for wid in ready:pool.submit(ctl.drive,wid)
        with ctl.lock:tail=list(ctl.journal.rows[seen:])
        on_rows(tail);seen+=len(tail)

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--out',required=True)
    p.add_argument('--suite',action='store_true')
    p.add_argument('--repeats',type=int,default=3)
    a=p.parse_args()
    if a.suite:
        rows=suite(a.out,NativeProvider,a.repeats)
        return 0 if all(r['status']=='PASS' for r in rows) else 1
    ctl=make(a.out,NativeProvider())
    print('WP1 capture-only terminal. /upload artifact-python; /switch yes|no; /focus ID; /feedback 解决了|没解决|找错了; /quit')
    pool=concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future=None
    import threading
    done=threading.Event()
    def monitor():
        def on_rows(rows):
            for row in rows:
                if row['kind'] in ('status_card','captured_result','failure'):
                    print('\n'+json.dumps(row,ensure_ascii=False),flush=True)
        monitor_controller(ctl,pool,done,on_rows=on_rows)
    watch=threading.Thread(target=monitor,daemon=True);watch.start()
    try:
        while True:
            text=input('> ')
            if text=='/quit':break
            if text.startswith('/switch '):ctl.confirm_switch(text.endswith('yes'))
            elif text.startswith('/focus '):ctl.select_work(text.split(' ',1)[1])
            elif text.startswith('/feedback '):ctl.feedback(text.split(' ',1)[1]);continue
            elif text.startswith('/upload '):ctl.submit('补充附件，只检查结构。',text.split(' ',1)[1])
            else:ctl.submit(text)
            if ctl.focus:future=pool.submit(ctl.drive,ctl.focus)
    except (EOFError,KeyboardInterrupt):pass
    finally:
        ctl.close();done.set();watch.join(timeout=2)
        pool.shutdown(wait=True,cancel_futures=True);ctl.sources.close()
    return 0
if __name__=='__main__':raise SystemExit(main())
