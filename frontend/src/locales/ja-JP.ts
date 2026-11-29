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
import vpn from './ja-JP/vpn';

export default {
  ...passwordPolicy['ja-JP'],
  ...security['ja-JP'],
  ...mcp['ja-JP'],
  ...staticIps['ja-JP'],
  ...backups['ja-JP'],
  ...clientDownloads['ja-JP'],
  ...notifications['ja-JP'],
  ...sessionAudit['ja-JP'], 
  ...traffic['ja-JP'],
  ...vpn,
  ...certificate['ja-JP'],
  ...syslog['ja-JP'],
  ...auth['ja-JP'],
  ...overview['ja-JP'],
  ...shell['ja-JP'],
  ...feedback['ja-JP'],
};
