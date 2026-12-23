"""First install on AL2023 Nitro only. A typed, volume-specific confirmation is required for formatting."""
import json, os, re, subprocess, sys
from pathlib import Path

def output(*args):
    return subprocess.check_output(args,text=True).strip()
def run(*args):
    subprocess.run(args,check=True)
def require(ok,why):
    if not ok: raise SystemExit(why)

def select(disks,volume):
    require(re.fullmatch('vol-[0-9a-f]{8,17}',volume), 'Use the DataVolumeId output.')
    matches=[d for d in disks if (d.get('serial') or '').replace('-','')==volume.replace('-','')]
    require(len(matches)==1,'Expected one disk matching the EBS serial. Stop and check the attachment.')
    d=matches[0]
    require(d['type']=='disk' and re.fullmatch(r'nvme\d+n\d+', d['name']) and not d.get('children'),
            'Expected a separate whole Nitro disk with no partitions or child devices.')
    require(not any(d.get('mountpoints') or []),'Device is already mounted. Do not format it.')
    require(d.get('fstype') in (None,'','xfs'),'Unexpected filesystem. Check the disk manually.')
    return d

def main():
    require(os.geteuid()==0,'Run from sudo -i.')
    volume=os.environ.get('DATA_VOLUME','')
    target=Path('/srv/trivox')
    require(not target.is_symlink() and (not target.exists() or (not os.path.ismount(target) and not any(target.iterdir()))),
            'Mount point in use. For an existing mount verify it manually and skip this helper.')
    table=Path('/etc/fstab')
    lines=[line.split() for line in table.read_text().splitlines() if line.strip() and not line.strip().startswith('#')]
    require(not any(len(l)>1 and l[1]==str(target) for l in lines),'Mount already in fstab. Inspect before continuing.')
    disks=json.loads(output('lsblk','-J','-o','NAME,TYPE,SIZE,SERIAL,FSTYPE,MOUNTPOINTS'))['blockdevices']
    d=select(disks,volume)
    dev='/dev/'+d['name']
    print('Matched', dev, d['size'],volume,'filesystem',d.get('fstype') or 'unknown')
    require(output('lsblk','-nd','-o','SERIAL',dev).replace('-','')==volume.replace('-',''),'Serial changed.')
    if not d.get('fstype'):
        require(not output('wipefs','--noheadings','--output','TYPE',dev),'Disk signature found. No format attempted.')
        print('Formatting destroys any data. Only proceed for the NEW EMPTY /dev/sdf attachment verified in EC2.')
        require(input('Type FORMAT followed by a space and the volume ID to create XFS: ').strip()=='FORMAT '+volume,'Cancelled.')
        run('mkfs.xfs',dev)
    uuid=output('blkid','-s','UUID','-o','value',dev)
    require(re.fullmatch(r'[0-9a-fA-F-]{36}',uuid),'Missing filesystem UUID.')
    require(not any(l[0] in (dev,'UUID='+uuid) for l in lines),'Disk already listed in fstab.')
    target.mkdir(parents=True,exist_ok=True)
    run('mount','-t','xfs','-o','prjquota',dev,str(target))
    opts=output('findmnt','-n','-o','OPTIONS','--mountpoint',str(target)).split(',')
    require('prjquota' in opts or 'pquota' in opts,'XFS project quotas missing. Review the mount.')
    with table.open('a') as h:
        h.write('\nUUID='+uuid+' /srv/trivox xfs defaults,prjquota 0 0\n')
    run('systemctl','daemon-reload')
    run('findmnt','--mountpoint',str(target))
    print('Mounted. Check the contents before installing. Preserve any existing data.')
if __name__=='__main__':
    main()
