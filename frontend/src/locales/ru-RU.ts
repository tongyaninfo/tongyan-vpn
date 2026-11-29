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
import vpn from './ru-RU/vpn';

export default {
  ...passwordPolicy['ru-RU'],
  ...security['ru-RU'],
  ...mcp['ru-RU'],
  ...staticIps['ru-RU'],
  ...backups['ru-RU'],
  ...clientDownloads['ru-RU'],
  ...notifications['ru-RU'],
  ...sessionAudit['ru-RU'], 
  ...traffic['ru-RU'],
  ...vpn,
  ...certificate['ru-RU'],
  ...syslog['ru-RU'],
  ...auth['ru-RU'],
  ...overview['ru-RU'],
  ...shell['ru-RU'],
  ...feedback['ru-RU'],
};
