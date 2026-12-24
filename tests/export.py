# What Google Authenticator puts in its QR codes, made by Google's own protobuf:
# prints the two for tests/gui.rs. Needs the Python package `protobuf`.
import base64, urllib.parse
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory

F = descriptor_pb2.FieldDescriptorProto
file = descriptor_pb2.FileDescriptorProto(name="m.proto", package="m", syntax="proto3")
one = file.message_type.add(name="One")
for n, (name, kind) in enumerate([("secret", F.TYPE_BYTES), ("name", F.TYPE_STRING), ("issuer", F.TYPE_STRING), ("algorithm", F.TYPE_INT32), ("digits", F.TYPE_INT32), ("type", F.TYPE_INT32), ("counter", F.TYPE_INT64)], 1):
    one.field.add(name=name, number=n, type=kind, label=F.LABEL_OPTIONAL)
all = file.message_type.add(name="All")
all.field.add(name="otp", number=1, type=F.TYPE_MESSAGE, type_name=".m.One", label=F.LABEL_REPEATED)
for n, name in enumerate(["version", "size", "index", "id"], 2):
    all.field.add(name=name, number=n, type=F.TYPE_INT32, label=F.LABEL_OPTIONAL)
pool = descriptor_pool.DescriptorPool()
pool.Add(file)
All = message_factory.GetMessageClass(pool.FindMessageTypeByName("m.All"))

accounts = [
    [("Google", "max@example.org", "google secret 0001", 1, 1), ("Microsoft", "Microsoft:max@example.org", "microsoft secret 2", 1, 1), ("GitHub", "max@example.org", "Hello!\xde\xad\xbe\xef", 1, 1)],
    [("Big Shop", "max+shop@example.org", "a longer secret, for SHA-512 ÿ", 3, 2)],
]
for i, part in enumerate(accounts):
    m = All(version=1, size=len(accounts), index=i, id=-123456789)
    for issuer, name, key, algorithm, digits in part:
        m.otp.add(secret=key.encode("latin1"), name=name, issuer=issuer, algorithm=algorithm, digits=digits, type=2)
    print("otpauth-migration://offline?data=" + urllib.parse.quote(base64.b64encode(m.SerializeToString()), safe=""))
