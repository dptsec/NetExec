from nxc.nxcdb import DatabaseNavigator, print_help, print_table


class navigator(DatabaseNavigator):
    def do_clear_database(self, line):
        if input("This will destroy all data in the current database, are you SURE you want to run this? (y/n): ") == "y":
            self.db.clear_database()

    def help_clear_database(self):
        help_string = """
        clear_database
        THIS COMPLETELY DESTROYS ALL DATA IN THE CURRENTLY CONNECTED DATABASE
        YOU CANNOT UNDO THIS COMMAND
        """
        print_help(help_string)

    def do_hosts(self, line):
        data = [["HostID", "IP", "Hostname", "Port", "Discovery auth"]]
        data += [list(host) for host in self.db.get_hosts(filter_term=line.strip())]
        print_table(data, title="Hosts")

    def help_hosts(self):
        help_string = """
        hosts [filter_term]
        By default prints all hosts
        Table format:
        | 'HostID', 'IP', 'Hostname', 'Port', 'Discovery auth' |
        """
        print_help(help_string)

    def do_creds(self, line):
        data = [["CredID", "Total Logins", "Username", "Password"]]
        data += [[cred[0], f"{len(self.db.get_loggedin_relations(cred_id=cred[0]))} Host(s)", cred[1], cred[2]] for cred in self.db.get_credentials(filter_term=line.strip())]
        print_table(data, title="Credentials")

    def help_creds(self):
        help_string = """
        creds [filter_term]
        By default prints all creds
        Table format:
        | 'CredID', 'Total Logins', 'Username', 'Password' |
        """
        print_help(help_string)

    def do_targets(self, line):
        data = [["TargetID", "Host", "Target", "Auth", "Access", "Portals"]]
        data += [list(target) for target in self.db.get_targets(filter_term=line.strip())]
        print_table(data, title="Targets")

    def help_targets(self):
        help_string = """
        targets [filter_term]
        By default prints all targets, optionally filtered by host or target name
        Table format:
        | 'TargetID', 'Host', 'Target', 'Auth', 'Access', 'Portals' |
        """
        print_help(help_string)
