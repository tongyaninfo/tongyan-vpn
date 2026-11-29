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
import vpn from './zh-TW/vpn';

export default {
  ...passwordPolicy['zh-TW'],
  ...security['zh-TW'],
  ...mcp['zh-TW'],
  ...staticIps['zh-TW'],
  ...backups['zh-TW'],
  ...clientDownloads['zh-TW'],
  ...notifications['zh-TW'],
  ...sessionAudit['zh-TW'], 
  ...traffic['zh-TW'],
  ...vpn,
  ...certificate['zh-TW'],
  ...syslog['zh-TW'],
  ...auth['zh-TW'],
  ...overview['zh-TW'],
  ...shell['zh-TW'],
  ...feedback['zh-TW'],
};
