import mcp from './mcp';
import passwordPolicy from './passwordPolicy';
import security from './security';
import staticIps from './staticIps';
import backups from './backups';
import clientDownloads from './clientDownloads';
import notifications from './notifications';
import sessionAudit from './sessionAudit';
import traffic from './traffic';
import certificate from './certificate';
import syslog from './syslog';
import auth from './auth';
import overview from './overview';
import shell from './shell';
import feedback from './feedback';
import vpn from './ko-KR/vpn';

export default {
  ...passwordPolicy['ko-KR'],
  ...security['ko-KR'],
  ...mcp['ko-KR'],
  ...staticIps['ko-KR'],
  ...backups['ko-KR'],
  ...clientDownloads['ko-KR'],
  ...notifications['ko-KR'],
  ...sessionAudit['ko-KR'], 
  ...traffic['ko-KR'],
  ...vpn,
  ...certificate['ko-KR'],
  ...syslog['ko-KR'],
  ...auth['ko-KR'],
  ...overview['ko-KR'],
  ...shell['ko-KR'],
  ...feedback['ko-KR'],
};
