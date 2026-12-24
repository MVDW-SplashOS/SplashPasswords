# What apps do with a keyring, through secretstorage (encrypted sessions).
import sys, secretstorage as ss
from jeepney import DBusAddress, new_method_call
from jeepney.io.blocking import open_dbus_connection
c = ss.dbus_init()
what = sys.argv[1]
SURF = "com.splashos.Surf.Password"

def raw(path, iface, method, sig=None, body=()):
    a = DBusAddress(path, "org.freedesktop.secrets", iface)
    return c.send_and_get_reply(new_method_call(a, method, sig, body), timeout=5)

if what == "looks":
    print(len(list(ss.search_items(c, {"app": "a"}))))
elif what == "stores":
    k = ss.get_default_collection(c)
    assert not k.is_locked() and k.get_label() == "Login"
    k.create_item("One", {"app": "a", "n": "1"}, "één".encode())
    i = k.create_item("Two", {"app": "a", "n": "2"}, b"\0\xff")
    k.create_item("Two again", {"app": "a", "n": "2"}, b"\0\xfe", replace=True)
    assert i.get_secret() == b"\0\xfe" and i.get_label() == "Two again"
    i.set_label("Three"); i.set_secret(b"3")
    assert (i.get_label(), i.get_secret()) == ("Three", b"3")
    i.set_attributes({"app": "a", "n": "3"})
    assert len(list(ss.search_items(c, {"n": "3"}))) == 1 and not list(ss.search_items(c, {"n": "2"}))
    assert len(list(k.get_all_items())) == 2
elif what == "reads locked":
    found = list(ss.search_items(c, {"app": "a", "n": "1"}))
    assert len(found) == 1 and found[0].is_locked()
    try: found[0].get_secret(); assert False
    except ss.exceptions.LockedException: pass
    assert found[0].get_attributes() == {}
    assert not found[0].unlock()
    assert found[0].get_secret() == "één".encode() and found[0].get_attributes()["n"] == "1"
    next(iter(ss.search_items(c, {"n": "3"}))).delete()
    assert not list(ss.search_items(c, {"n": "3"}))
elif what == "lists":
    assert not list(ss.search_items(c, {"xdg:schema": SURF}))
    print(len(list(ss.search_items(c, {}))))
elif what.startswith("host "):
    a = dict(zip(("server", "user"), what.split()[1:]))
    a["protocol"] = "https"
    found = list(ss.search_items(c, a))
    if not found: print("none"); sys.exit()
    i, = found
    assert i.is_locked()
    if i.unlock(): print("refused"); sys.exit()
    print(i.get_attributes()["user"] + ":" + i.get_secret().decode())
elif what == "steals":
    i, = ss.search_items(c, {"server": "github.com"})
    i.unlock()
    d = ss.dbus_init()
    j = ss.Item(d, i.item_path)
    assert j.get_attributes() == {}
    try: print("stolen", j.get_secret())
    except Exception: print("ok")
elif what == "surf":
    found = list(ss.search_items(c, {"xdg:schema": SURF}))
    for i in found:
        if i.is_locked(): i.unlock()
    out = []
    for i in found:
        a = i.get_attributes()
        out.append(f'{a["origin"]} {a["username"]} {i.get_secret().decode()}')
    print("\n".join(sorted(out)))
    web = [i for i in found if "/managers/" in i.item_path]
    if web:
        try: web[0].delete(); assert False
        except Exception as e: assert "Passwords" in str(e), e
elif what == "surf saves":
    ss.get_default_collection(c).create_item("x", {"xdg:schema": SURF, "origin": "https://github.com", "username": "max"}, b"newer", replace=True)
