"""Build an arm64 device application. No credentials or provisioning profiles in the IPA."""
import argparse, sys, os, math, plistlib, subprocess as sp, tempfile, zipfile
from pathlib import Path
from PIL import Image,ImageDraw
base=Path(__file__).resolve().parent
parser=argparse.ArgumentParser()
parser.add_argument('--llvm',type=Path,required=True)
parser.add_argument('--sdk',type=Path,required=True)
parser.add_argument('--out',type=Path,required=True)
args=parser.parse_args()
def tool(name):
    return args.llvm/(name+('.exe' if os.name=='nt' else ''))
def icons(app):
    n=1024
    im=Image.new('RGB',(n,n));pix=im.load()
    for y in range(n):
        for x in range(n):
            k=math.exp(-((x/n-.78)**2+(y/n-.07)**2)*3.3)
            pix[x,y]=(int(5+3*k),int(22+113*k),int(45+93*k))
    d=ImageDraw.Draw(im)
    for i in range(3):
        r=175+90*i
        d.arc((512-r,512-r,512+r,512+r),210,330,fill=['#58f4ce','#40cfcb','#3abfc4'][i],width=27)
    path=[(158,637),(340,637),(448,419),(560,762),(665,538),(723,637),(863,637)]
    d.line(path,width=63,fill='#edfffa',joint='curve')
    for x,y in path:d.ellipse((x-31,y-31,x+31,y+31),fill='#edfffa')
    d.ellipse((786,560,940,714),fill='#23dcbd')
    for s,name in [(120,'Icon60@2x'),(180,'Icon60@3x'),(1024,'Icon')]:
        im.resize((s,s),Image.Resampling.LANCZOS).save(app/(name+'.png'))
def build(tmp):
    app=tmp/'Payload'/'NetMind.app';app.mkdir(parents=True)
    compiler=tool('clang-23') if tool('clang-23').exists() else tool('clang')
    objs=[]
    for source in ('NetMind','Gateway','Lang'):
        obj=tmp/(source+'.o')
        sp.run([compiler,'--no-default-config','-target','arm64-apple-ios16.0','-isysroot',args.sdk,'-fobjc-arc','-fblocks','-Oz','-Wall','-Wextra','-Wno-unused-parameter','-Werror','-c',base/(source+'.m'),'-o',obj],check=True)
        objs.append(obj)
    frameworks=['Foundation','CoreFoundation','UIKit','Security','QuartzCore','CoreGraphics']
    lld=tool('ld.lld')
    if lld.exists():
        link_cmd=[lld,'-flavor','darwin','-arch','arm64','-platform_version','ios','16.0','26.0','-syslibroot',args.sdk,'-dead_strip','-no_adhoc_codesign','-headerpad','0x4000','-S','-x','-o',app/'NetMind',*objs,*[s for f in frameworks for s in ('-framework',f)],'-lSystem','-lobjc']
    else:
        sdk_ver='18.0'
        sdk_plist=args.sdk/'SDKSettings.plist'
        if sdk_plist.exists():
            try:
                sdk_ver=str(plistlib.loads(sdk_plist.read_bytes()).get('Version',sdk_ver))
            except Exception:
                pass
        link_cmd=[tool('ld'),'-arch','arm64','-platform_version','ios','16.0',sdk_ver,'-syslibroot',args.sdk,'-dead_strip','-headerpad','0x4000','-S','-x','-o',app/'NetMind',*objs,*[s for f in frameworks for s in ('-framework',f)],'-lSystem','-lobjc']
    sp.run(link_cmd,check=True)
    props=dict(CFBundleName='NetMind',CFBundleDisplayName='NetMind',CFBundleDevelopmentRegion='en',CFBundleLocalizations=['en','zh-Hans'],CFBundlePackageType='APPL',CFBundleInfoDictionaryVersion='6.0',CFBundleIdentifier='io.github.jacky0227.netmind',CFBundleExecutable='NetMind',CFBundleVersion='1',CFBundleShortVersionString='1.0.0',MinimumOSVersion='16.0',LSRequiresIPhoneOS=True,UIDeviceFamily=[1],UIRequiredDeviceCapabilities=['arm64'],CFBundleSupportedPlatforms=['iPhoneOS'],UILaunchScreen={},UIApplicationSceneManifest=dict(UIApplicationSupportsMultipleScenes=False,UISceneConfigurations={'UIWindowSceneSessionRoleApplication':[dict(UISceneConfigurationName='NetMind',UISceneDelegateClassName='NMScene')]}),UISupportedInterfaceOrientations=['UIInterfaceOrientationPortrait'],NSLocalNetworkUsageDescription='Connect to your OpenWrt router to monitor traffic, device behavior profiles, and local security alerts.',NSAppTransportSecurity=dict(NSAllowsLocalNetworking=True),CFBundleIconFiles=['Icon60'],CFBundleIcons={'CFBundlePrimaryIcon':{'CFBundleIconFiles':['Icon60']}})
    (app/'Info.plist').write_bytes(plistlib.dumps(props))
    for lang,desc in [
        ('zh-Hans','连接家里的 OpenWrt 路由器，读取流量、设备行为画像和本地安全告警。'),
        ('en','Connect to your OpenWrt router to monitor traffic, device behavior profiles, and local security alerts.'),
    ]:
        lproj=app/(lang+'.lproj');lproj.mkdir(parents=True,exist_ok=True)
        (lproj/'InfoPlist.strings').write_bytes(plistlib.dumps({'NSLocalNetworkUsageDescription':desc},fmt=plistlib.FMT_BINARY))
    icons(app)
    args.out.parent.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(args.out,'w',compression=zipfile.ZIP_DEFLATED) as z:
        for f in sorted(app.rglob('*')):
            if f.is_dir(): continue
            entry=zipfile.ZipInfo(f.relative_to(tmp).as_posix())
            entry.create_system=3;entry.external_attr=(0o100755 if f.name=='NetMind' else 0o100644)<<16
            z.writestr(entry,f.read_bytes(),compress_type=zipfile.ZIP_DEFLATED)
    with zipfile.ZipFile(args.out) as z:
        assert z.testzip() is None
        print('Validated',args.out,args.out.stat().st_size)
args.out.resolve().parent.mkdir(parents=True,exist_ok=True)
with tempfile.TemporaryDirectory(dir=args.out.resolve().parent) as folder:build(Path(folder))
