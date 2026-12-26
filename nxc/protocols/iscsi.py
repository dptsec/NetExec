from pyiscsiclient import (
    DEFAULT_INITIATOR, LOGIN_AUTHENTICATION_FAILURE, LOGIN_STATUS,
    ChapRequired, IscsiClient, IscsiError, LoginError, ScsiError,
)

from nxc.config import process_secret
from nxc.connection import connection
from nxc.logger import NXCAdapter
from nxc.protocols.iscsi.disk import describe, format_size


class iscsi(connection):
    # SPC peripheral device types
    DEVICE_TYPES = {0: "Disk", 1: "Tape", 5: "CD/DVD", 8: "Changer", 12: "RAID"}
    DUMP_CHUNK = 1 << 20

    def __init__(self, args, db, host):
        self.discovery_auth = None
        self.discovered = []
        connection.__init__(self, args, db, host)

    def proto_logger(self):
        self.logger = NXCAdapter(
            extra={
                "protocol": "ISCSI",
                "host": self.host,
                "port": self.port,
                "hostname": self.hostname,
            }
        )

    def session(self, target=None, username=None, password=None):
        """
        Reconnect and log in to a target, or to a discovery session without one.
        None is offered before CHAP so that a target needing no authentication selects it.
        """
        self.conn.disconnect()
        self.conn.connect()
        try:
            return self.conn.login(target, username, password, ("None", "CHAP"))
        finally:
            if self.conn.address != (self.host, self.port):
                self.logger.display(f"Redirected to {self.conn.address[0]}:{self.conn.address[1]}")

    def end_session(self):
        try:
            self.conn.logout()
        except (IscsiError, OSError) as e:
            self.logger.debug(f"Error logging out: {e}")

    def create_conn_obj(self):
        self.conn = IscsiClient(self.host, self.port, self.args.iscsi_timeout, self.args.initiator_name or DEFAULT_INITIATOR)
        try:
            self.discovery_auth = self.session()
        except ChapRequired:
            self.discovery_auth = "CHAP"
        except LoginError as e:
            self.discovery_auth = LOGIN_STATUS.get(e.status, str(e))
        except (IscsiError, OSError) as e:
            self.logger.debug(f"Error connecting to iSCSI host: {e}")
            return False
        return True

    def discover(self):
        """List the targets on the open discovery session, then close it"""
        try:
            self.discovered = self.conn.discover()
        except (IscsiError, OSError) as e:
            self.logger.fail(f"Error discovering targets: {e}")
        self.end_session()

    def enum_host_info(self):
        if self.discovery_auth == "None":
            self.discover()
        self.db.add_host(self.host, self.hostname, self.port, self.discovery_auth)

    def print_host_info(self):
        self.logger.display(f"(targets:{len(self.discovered) if self.discovery_auth == 'None' else 'unknown'}) (discovery auth:{self.discovery_auth})")

    def plaintext_login(self, username, password):
        target = self.args.target_name
        try:
            method = self.session(target, username, password)
        except (IscsiError, OSError) as e:
            self.logger.fail(f"{username}:{process_secret(password)}: {e}")
            if isinstance(e, LoginError) and e.status == LOGIN_AUTHENTICATION_FAILURE:
                self.inc_failed_login(username)
            return False

        self.username, self.password = username, password
        if method == "None":
            self.logger.success(f"{target or 'Discovery'} requires no authentication")
        else:
            self.logger.success(f"{username}:{process_secret(password)}")
            self.db.add_loggedin_relation(self.db.add_credential(username, password), self.db.get_hosts(self.host)[0].id)
        if target or self.discovered:
            self.end_session()
        else:
            self.discover()
        return True

    def disconnect(self):
        self.conn.disconnect()

    def open_target(self, name):
        """
        Log in to a target with the credentials of a successful login, if any.
        Returns its AuthMethod and, when it is not accessible, the reason.
        """
        try:
            return self.session(name, self.username, self.password), None
        except ChapRequired:
            return "CHAP", "credentials required"
        except LoginError as e:
            return self.conn.params.get("AuthMethod", "-"), LOGIN_STATUS.get(e.status, str(e))
        except (IscsiError, OSError) as e:
            return "-", str(e)

    def targets(self):
        if not self.discovered:
            self.logger.fail("No targets discovered")
            return
        self.logger.display("Enumerating iSCSI targets")
        self.logger.highlight(f"{'Auth':<6}{'Access':<24}{'Target':<50} {'Portals'}")
        self.logger.highlight(f"{'----':<6}{'------':<24}{'------':<50} {'-------'}")
        for target in self.discovered:
            auth, error = self.open_target(target.name)
            if not error:
                self.end_session()
            portals = ", ".join(target.addresses)
            self.db.add_target(self.host, target.name, auth, error or "accessible", portals)
            self.logger.highlight(f"{auth:<6}{error or 'accessible':<24}{target.name:<50} {portals}")

    def print_lun(self, lun):
        inquiry = self.conn.inquiry(lun)
        size = contents = "-"
        # Only a connected direct-access device has blocks to read
        if not inquiry.qualifier and not inquiry.device_type:
            blocks, block_size = self.conn.read_capacity(lun)
            size = format_size(blocks * block_size)
            contents = describe(lambda lba, count: self.conn.read(lun, lba, min(count, blocks - lba), block_size) if lba < blocks else b"", block_size)
        device_type = "-" if inquiry.qualifier else self.DEVICE_TYPES.get(inquiry.device_type, hex(inquiry.device_type))
        self.logger.highlight(f"{lun:<7}{device_type:<9}{size:<10}{f'{inquiry.vendor} {inquiry.product}':<26} {contents}")

    def luns(self):
        names = [self.args.target_name] if self.args.target_name else [target.name for target in self.discovered]
        if not names:
            self.logger.fail("No targets discovered")
        for name in names:
            _, error = self.open_target(name)
            if error:
                self.logger.fail(f"{name}: {error}")
                continue
            self.logger.display(f"Enumerating LUNs of {name}")
            self.logger.highlight(f"{'LUN':<7}{'Type':<9}{'Size':<10}{'Device':<26} {'Contents'}")
            self.logger.highlight(f"{'---':<7}{'----':<9}{'----':<10}{'------':<26} {'--------'}")
            try:
                for lun in self.conn.report_luns():
                    try:
                        self.print_lun(lun)
                    except ScsiError as e:
                        self.logger.fail(f"LUN {lun}: {e}")
            except (IscsiError, OSError) as e:
                self.logger.fail(f"Error enumerating LUNs of {name}: {e}")
                continue
            self.end_session()

    def dump_lun(self):
        lun, path = self.args.dump_lun
        if not self.args.target_name or not lun.isdigit():
            self.logger.fail("--dump-lun requires --target-name and a LUN number")
            return
        _, error = self.open_target(self.args.target_name)
        if error:
            self.logger.fail(f"{self.args.target_name}: {error}")
            return
        try:
            blocks, block_size = self.conn.read_capacity(int(lun))
            self.logger.display(f"Dumping LUN {lun} ({format_size(blocks * block_size)}) to {path}")
            chunk = max(1, self.DUMP_CHUNK // block_size)
            with open(path, "wb") as image:
                for lba in range(0, blocks, chunk):
                    image.write(self.conn.read(int(lun), lba, min(chunk, blocks - lba), block_size))
        except (IscsiError, OSError) as e:
            self.logger.fail(f"Error dumping LUN {lun}: {e}")
            return
        self.logger.success(f"Dumped LUN {lun} of {self.args.target_name} to {path}")
        self.end_session()
