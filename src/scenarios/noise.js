// Hard mode: much more ordinary activity to sift through. It is added after the
// scenario, and deliberately never adds anything that would change an answer:
// no denied files, no approved changes for the attack, and only internal web traffic.
import { makeRng } from '../random.js';
import { HOUR } from './world.js';

export function addNoise(w) {
  const rng = makeRng(`noise:${w.seed}`);
  const { server, victimPc, otherPc, others } = w;
  const when = () => rng.int(7 * HOUR, 12 * HOUR);
  const outside = () => `${rng.pick(['45.83.64', '80.94.95', '185.224.128'])}.${rng.int(2, 250)}`;

  // Internet background scanning: a few guesses at names that do not exist here.
  for (let i = 0; i < 30; i++) {
    const ip = outside();
    const at = when();
    for (let n = rng.int(1, 4); n > 0; n--) w.auth(at + n * 7, { account: rng.pick(['oracle', 'postgres', 'ubuntu', 'guest', 'ftp', 'support']), ip, ok: false });
  }
  for (let i = 0; i < 90; i++) {
    const p = rng.pick(others);
    w.auth(when(), { account: p.name, ip: p.ip, ok: rng.next() > 0.12 });
  }

  const programs = w.pick(
    [['excel.exe', 'excel.exe'], ['teams.exe', 'teams.exe'], ['powershell.exe', 'powershell.exe -File C:\\Scripts\\inventory.ps1'], ['cmd.exe', 'cmd.exe /c gpupdate /force'], ['notepad.exe', 'notepad.exe notes.txt']],
    [['bash', 'bash /opt/scripts/inventory.sh'], ['python3', 'python3 /opt/app/report.py'], ['curl', 'curl -s http://localhost/health'], ['find', 'find /var/log -mtime +30 -delete'], ['apt', 'apt list --upgradable']],
  );
  for (let i = 0; i < 120; i++) {
    const [name, cmd] = rng.pick(programs);
    w.proc(when(), rng.pick([server.name, server.name, victimPc.name, otherPc.name]), rng.pick(others).name, name, cmd, w.pick('explorer.exe', 'bash'));
  }
  const paths = w.pick(['D:\\Shares\\Sales\\pipeline.xlsx', 'D:\\Shares\\IT\\notes.txt', 'D:\\Shares\\HR\\holidays.xlsx'], ['/srv/data/sales/pipeline.csv', '/srv/data/it/notes.txt', '/srv/data/hr/holidays.csv']);
  for (let i = 0; i < 100; i++) w.file(when(), { account: rng.pick(others).name, action: rng.pick(['Read', 'Read', 'Modify']), path: rng.pick(paths) });
  const internal = [['10.20.0.5', 'portal.cysacorp.example'], ['10.20.0.6', 'wiki.cysacorp.example'], ['10.20.0.7', 'print.cysacorp.example']];
  for (let i = 0; i < 120; i++) {
    const p = rng.pick(others);
    const [dest, domain] = rng.pick(internal);
    w.net(when(), { computer: server.name, src: p.ip, dest, domain });
  }
  for (let i = 0; i < 12; i++) {
    const p = rng.pick(others);
    w.audit(when(), { actor: p.name, action: 'PasswordChanged', target: p.name, details: 'User changed own password' });
    w.mail(when(), { sender: rng.pick(['events@vendor-updates.example', 'facilities@cysacorp.example', 'digest@industry-news.example']), recipient: p.name, subject: rng.pick(['Weekly digest', 'Kitchen refurbishment', 'Invitation: webinar']) });
  }
}
