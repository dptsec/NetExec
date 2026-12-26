from sqlalchemy import Column, ForeignKeyConstraint, Integer, PrimaryKeyConstraint, String, UniqueConstraint, func, select
from sqlalchemy.dialects.sqlite import Insert
from sqlalchemy.orm import declarative_base

from nxc.database import BaseDB, format_host_query

Base = declarative_base()


class database(BaseDB):
    def __init__(self, db_engine):
        self.CredentialsTable = None
        self.HostsTable = None
        self.LoggedinRelationsTable = None
        self.TargetsTable = None

        super().__init__(db_engine)

    class Credential(Base):
        __tablename__ = "credentials"
        id = Column(Integer)
        username = Column(String)
        password = Column(String)

        __table_args__ = (
            PrimaryKeyConstraint("id"),
            UniqueConstraint("username", "password"),
        )

    class Host(Base):
        __tablename__ = "hosts"
        id = Column(Integer)
        ip = Column(String)
        hostname = Column(String)
        port = Column(Integer)
        discovery_auth = Column(String)

        __table_args__ = (
            PrimaryKeyConstraint("id"),
            UniqueConstraint("ip"),
        )

    class LoggedInRelation(Base):
        __tablename__ = "loggedin_relations"
        id = Column(Integer)
        cred_id = Column(Integer)
        host_id = Column(Integer)

        __table_args__ = (
            PrimaryKeyConstraint("id"),
            ForeignKeyConstraint(["cred_id"], ["credentials.id"]),
            ForeignKeyConstraint(["host_id"], ["hosts.id"]),
        )

    class Target(Base):
        __tablename__ = "targets"
        id = Column(Integer)
        host = Column(String)
        name = Column(String)
        auth = Column(String)
        access = Column(String)
        portals = Column(String)

        __table_args__ = (
            PrimaryKeyConstraint("id"),
            UniqueConstraint("host", "name"),
        )

    @staticmethod
    def db_schema(db_conn):
        Base.metadata.create_all(db_conn)

    def reflect_tables(self):
        self.CredentialsTable = self.reflect_table(self.Credential)
        self.HostsTable = self.reflect_table(self.Host)
        self.LoggedinRelationsTable = self.reflect_table(self.LoggedInRelation)
        self.TargetsTable = self.reflect_table(self.Target)

    def upsert(self, table, key, row):
        """Insert row, or update the existing row with the same key columns"""
        q = Insert(table)
        self.db_execute(q.on_conflict_do_update(index_elements=key, set_={column: q.excluded[column] for column in row if column not in key}), [row])

    def add_host(self, ip, hostname, port, discovery_auth):
        self.upsert(self.HostsTable, ["ip"], {"ip": ip, "hostname": hostname, "port": port, "discovery_auth": discovery_auth})

    def get_hosts(self, filter_term=None):
        q = select(self.HostsTable)
        return self.db_execute(format_host_query(q, filter_term, self.HostsTable) if filter_term else q).all()

    def add_credential(self, username, password):
        """Add the credential if it is new and return its ID"""
        self.db_execute(Insert(self.CredentialsTable).on_conflict_do_nothing(), [{"username": username, "password": password}])
        return self.db_execute(select(self.CredentialsTable.c.id).filter_by(username=username, password=password)).scalar()

    def get_credentials(self, filter_term=None):
        q = select(self.CredentialsTable)
        return self.db_execute(q.filter(func.lower(self.CredentialsTable.c.username).like(f"%{filter_term.lower()}%")) if filter_term else q).all()

    def add_loggedin_relation(self, cred_id, host_id):
        if not self.get_loggedin_relations(cred_id, host_id):
            self.db_execute(Insert(self.LoggedinRelationsTable), [{"cred_id": cred_id, "host_id": host_id}])

    def get_loggedin_relations(self, cred_id=None, host_id=None):
        q = select(self.LoggedinRelationsTable)
        if cred_id:
            q = q.filter(self.LoggedinRelationsTable.c.cred_id == cred_id)
        if host_id:
            q = q.filter(self.LoggedinRelationsTable.c.host_id == host_id)
        return self.db_execute(q).all()

    def add_target(self, host, name, auth, access, portals):
        self.upsert(self.TargetsTable, ["host", "name"], {"host": host, "name": name, "auth": auth, "access": access, "portals": portals})

    def get_targets(self, filter_term=None):
        """Return targets, optionally filtered by host or target name"""
        q = select(self.TargetsTable)
        if filter_term:
            like_term = f"%{filter_term.lower()}%"
            q = q.filter(func.lower(self.TargetsTable.c.host).like(like_term) | func.lower(self.TargetsTable.c.name).like(like_term))
        return self.db_execute(q).all()
