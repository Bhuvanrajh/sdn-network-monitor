from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, CONFIG_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib import hub
import time

# Packet parsing
from ryu.lib.packet import packet, ethernet, ipv4


class SDNController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SDNController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        self.stats = {}

        # Monitoring thread
        self.monitor_thread = hub.spawn(self._monitor)

    # Switch connection
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        parser = dp.ofproto_parser
        ofproto = dp.ofproto

        self.datapaths[dp.id] = dp
        self.mac_to_port[dp.id] = {}

        # Table-miss → send packets to controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                         ofproto.OFPCML_NO_BUFFER)]

        self.add_flow(dp, 0, match, actions)

    # Add flow rule
    def add_flow(self, dp, priority, match, actions):
        parser = dp.ofproto_parser
        ofproto = dp.ofproto

        inst = [parser.OFPInstructionActions(
            ofproto.OFPIT_APPLY_ACTIONS, actions)]

        mod = parser.OFPFlowMod(
            datapath=dp,
            priority=priority,
            match=match,
            instructions=inst
        )
        dp.send_msg(mod)

    # Packet handling (Learning Switch + Firewall)
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        parser = dp.ofproto_parser
        ofproto = dp.ofproto
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth_pkt = pkt.get_protocol(ethernet.ethernet)

        if eth_pkt is None:
            return

        dst = eth_pkt.dst
        src = eth_pkt.src

        # 🔥 FIREWALL FIRST
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt:
            if ip_pkt.src == "10.0.0.1" and ip_pkt.dst == "10.0.0.2":
                print("❌ Blocked traffic from h1 to h2")
                return  # DROP

        dpid = dp.id
        self.mac_to_port.setdefault(dpid, {})

        # Learn MAC
        self.mac_to_port[dpid][src] = in_port

        # Forward decision
        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # ✅ Prevent flow install for blocked traffic
        if not (ip_pkt and ip_pkt.src == "10.0.0.1" and ip_pkt.dst == "10.0.0.2"):
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst)
            self.add_flow(dp, 1, match, actions)

        # Send packet
        out = parser.OFPPacketOut(
            datapath=dp,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=msg.data
        )
        dp.send_msg(out)

    # Monitoring thread
    def _monitor(self):
        while True:
            for dp in self.datapaths.values():
                self.request_stats(dp)
            hub.sleep(5)

    # Request stats
    def request_stats(self, dp):
        parser = dp.ofproto_parser
        req = parser.OFPPortStatsRequest(
            dp, 0, dp.ofproto.OFPP_ANY
        )
        dp.send_msg(req)

    # Handle stats reply
    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_stats_reply_handler(self, ev):
        dpid = ev.msg.datapath.id
        now = time.time()

        for stat in ev.msg.body:
            port = stat.port_no
            key = (dpid, port)

            total_bytes = stat.rx_bytes + stat.tx_bytes

            if key in self.stats:
                prev_bytes, prev_time = self.stats[key]

                # ✅ FIXED LINE
                bandwidth = (total_bytes - prev_bytes) / (now - prev_time) / 1024

                print(f"[SW:{dpid}] Port {port} → {bandwidth:.2f} KB/s")

            self.stats[key] = (total_bytes, now)