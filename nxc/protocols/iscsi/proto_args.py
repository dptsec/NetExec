def proto_args(parser, parents):
    iscsi_parser = parser.add_parser("iscsi", help="own stuff using iSCSI", parents=parents)
    iscsi_parser.add_argument("--port", type=int, default=3260, help="iSCSI port (default: %(default)s)")
    iscsi_parser.add_argument("--iscsi-timeout", type=int, default=5, help="iSCSI connection timeout (default: %(default)ss)")
    iscsi_parser.add_argument("--initiator-name", metavar="IQN", help="Initiator name to present, e.g. one a target's ACL allows")
    iscsi_parser.add_argument("--target-name", metavar="IQN", help="Target to authenticate to instead of the discovery session; required by --dump-lun and limits --luns")

    dgroup = iscsi_parser.add_argument_group("iSCSI Mapping/Enumeration")
    dgroup.add_argument("--targets", action="store_true", help="List targets and whether each is accessible")
    dgroup.add_argument("--luns", action="store_true", help="List the LUNs of every accessible target and what they contain")
    dgroup.add_argument("--dump-lun", nargs=2, metavar=("LUN", "FILE"), help="Download a LUN as a raw disk image. Example: --dump-lun 0 disk.img")

    return parser
