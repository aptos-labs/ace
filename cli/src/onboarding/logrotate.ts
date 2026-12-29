// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { execSync } from 'child_process';
import { mkdirSync, writeFileSync } from 'fs';
import { homedir } from 'os';
import * as path from 'path';

const LOGROTATE_DIR   = path.join(homedir(), '.ace', 'logrotate');
const LOGROTATE_STATE = path.join(LOGROTATE_DIR, 'logrotate.state');

export function writeLogrotateConf(logFile: string, maxMb: number): string {
    mkdirSync(LOGROTATE_DIR, { recursive: true });
    const confFile = path.join(LOGROTATE_DIR, path.basename(logFile) + '.conf');
    const conf = [
        `${logFile} {`,
        `    size ${maxMb}M`,
        `    rotate 1`,
        `    copytruncate`,
        `    nocompress`,
        `    missingok`,
        `    notifempty`,
        `}`,
    ].join('\n') + '\n';
    writeFileSync(confFile, conf);
    return confFile;
}

export function runLogrotate(confFile: string): void {
    try {
        execSync(`logrotate --state ${LOGROTATE_STATE} ${confFile}`, { stdio: 'ignore' });
    } catch { /* rotation errors are non-fatal */ }
}
