"""Run with the managed Hermes Python and Cargo on PATH. Synthetic data only."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as tmp:
        root = Path(tmp).resolve()
        (root / '.dotway-isolated-test').touch()
        env = {k:v for k,v in os.environ.items() if not k.startswith(('HERMES_', 'XDG_'))}
        env.update(USERPROFILE=str(root), HOME=str(root), LOCALAPPDATA=str(root/'Local'),
                   APPDATA=str(root/'Roaming'), DOTWAY_FIXTURE_PYTHON=sys.executable)
        subprocess.run([sys.executable, '-IB', '-c', r"""
from persistence_assembly import open_persistence, profile_scope
from persistence.conversation.sessions import NewSession
from persistence.conversation.messages import NewMessage
from pathlib import Path
import sys
home=profile_scope('default').profile_dir
assert Path(sys.argv[1]).resolve() in home.resolve().parents, home
print(home)
with open_persistence(profile_scope(home=home), eager=True) as p:
 for i in range(33):
  name = 'filler' + str(i)
  p.sessions.create(NewSession(name,'desktop',profile_name='default',cwd=str(Path.home())))
  p.messages.append(name,NewMessage('user','filler '+name))
 for name in ('desktop','gui','cli','acp','tool','subagent'):
  p.sessions.create(NewSession(name,name,profile_name='default',cwd=str(Path.home())))
  p.messages.append(name,NewMessage('user','orchid '+name))
  p.messages.append(name,NewMessage('assistant','visible',reasoning='internal'))
  p.messages.append(name,NewMessage('user','[ASYNC DELEGATION private]'))
""", str(root)], env=env, check=True)
        subprocess.run(['cargo','test','--offline','--locked','-p','dotway-cloud','--test',
                        'loopback','--','fixture-hermes'], env=env, check=True)
