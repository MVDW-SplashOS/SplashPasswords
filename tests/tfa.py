# switch on two-step codes for the test user; prints the secret
import hashlib,base64,json,sys,urllib.request,urllib.parse,ssl,pyotp
url,mail,pw=sys.argv[1:4]; b=lambda x:base64.b64encode(x).decode()
mk=hashlib.pbkdf2_hmac("sha256",pw.encode(),mail.encode(),600000); mh=b(hashlib.pbkdf2_hmac("sha256",mk,pw.encode(),1))
c=ssl._create_unverified_context()
def call(p,d,h,m="POST"):
    try: return json.loads(urllib.request.urlopen(urllib.request.Request(url+p,d,h,method=m),context=c).read() or b"null")
    except urllib.error.HTTPError as e: print(e.read().decode()); raise
t=call("/identity/connect/token",urllib.parse.urlencode(dict(grant_type="password",username=mail,password=mh,scope="api offline_access",client_id="cli",deviceType=8,deviceIdentifier="11111111-2222-3333-4444-555555555555",deviceName="t")).encode(),{"Content-Type":"application/x-www-form-urlencoded","Bitwarden-Client-Version":"2026.11.2","Bitwarden-Client-Name":"cli"})["access_token"]
h={"Content-Type":"application/json","Authorization":"Bearer "+t}
r=call("/api/two-factor/get-authenticator",json.dumps({"masterPasswordHash":mh}).encode(),h); k=r["authenticator"]["key"]
call("/api/two-factor/authenticator",json.dumps({"masterPasswordHash":mh,"key":k,"userVerificationToken":r["userVerificationToken"],"token":pyotp.TOTP(k).now()}).encode(),h,"PUT")
print(k)
