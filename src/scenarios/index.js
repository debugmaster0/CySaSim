// The scenario library. To add one: write a file here and list it below.
// Case codes depend on the position in this list, so add new ones at the end (26 at most).
import passwordGuessing from './password-guessing.js';
import passwordSpraying from './password-spraying.js';
import credentialStuffing from './credential-stuffing.js';
import accountTakeover from './account-takeover.js';
import lateralMovement from './lateral-movement.js';
import privilegeEscalation from './privilege-escalation.js';
import rogueAccount from './rogue-account.js';
import dataExfiltration from './data-exfiltration.js';
import commandAndControl from './command-and-control.js';
import networkRecon from './network-recon.js';
import denialOfService from './denial-of-service.js';
import distributedDenialOfService from './distributed-denial-of-service.js';
import phishing from './phishing.js';
import persistence from './persistence.js';
import ransomware from './ransomware.js';
import vulnerabilityScan from './benign-vulnerability-scan.js';
import backupTransfer from './benign-backup-transfer.js';
import travellingUser from './benign-travelling-user.js';
import forgottenPassword from './benign-forgotten-password.js';
import reportedEmail from './benign-reported-email.js';
import trafficSurge from './benign-traffic-surge.js';

export const SCENARIOS = [
  passwordGuessing, passwordSpraying, credentialStuffing, accountTakeover, lateralMovement,
  privilegeEscalation, rogueAccount, dataExfiltration, commandAndControl, networkRecon,
  denialOfService, distributedDenialOfService, phishing,
  vulnerabilityScan, backupTransfer, travellingUser, forgottenPassword, reportedEmail, trafficSurge,
  persistence, ransomware,
];
