# register a user as the official clients do (PBKDF2, account key, RSA pair)
import hashlib,os,base64,json,sys,hmac,urllib.request
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
from cryptography.hazmat.primitives import padding,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives import hashes
url,mail,pw=sys.argv[1:4]; b=lambda x:base64.b64encode(x).decode()
mk=hashlib.pbkdf2_hmac("sha256",pw.encode(),mail.encode(),600000)
mh=b(hashlib.pbkdf2_hmac("sha256",mk,pw.encode(),1))
def enc(d,k,m):
    iv=os.urandom(16);p=padding.PKCS7(128).padder();d=p.update(d)+p.finalize()
    e=Cipher(algorithms.AES(k),modes.CBC(iv)).encryptor();c=e.update(d)+e.finalize()
    return f"2.{b(iv)}|{b(c)}|{b(hmac.new(m,iv+c,'sha256').digest())}"
x=lambda i:HKDFExpand(hashes.SHA256(),32,i).derive(mk)
uk=os.urandom(64); r=rsa.generate_private_key(65537,2048)
der=lambda:r.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
pub=r.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
import ssl
c=ssl._create_unverified_context()
def post(p,j):
    q=urllib.request.Request(url+p,json.dumps(j).encode(),{"Content-Type":"application/json"})
    try: return urllib.request.urlopen(q,context=c).read().decode()
    except urllib.error.HTTPError as e: print(e.read().decode()); raise
t=post("/identity/accounts/register/send-verification-email",{"email":mail,"name":"Test"})
print(post("/identity/accounts/register/finish",{"email":mail,"emailVerificationToken":t,"masterPasswordHash":mh,"userSymmetricKey":enc(uk,x(b"enc"),x(b"mac")),"userAsymmetricKeys":{"publicKey":b(pub),"encryptedPrivateKey":enc(der(),uk[:32],uk[32:])},"kdf":0,"kdfIterations":600000}))
