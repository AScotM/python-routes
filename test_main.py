import unittest
import main
import tempfile
from pathlib import Path

class Tests(unittest.TestCase):
    def test_ipv4(self):
        self.assertEqual(main.address('0100007F',4),'127.0.0.1')
    def test_ipv6(self):
        self.assertEqual(main.address('00000000000000000000000001000000',6),'::1')
    def test_invalid(self):
        with self.assertRaises(ValueError):
            main.address('invalid',4)
    def test_socket(self):
        c=main.parse_socket('0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 123',4,'TCP')
        self.assertEqual((c.local_port,c.state,c.inode),(22,'LISTEN',123))
    def test_atomic(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'report'
            main.atomic_write(p,'hello')
            self.assertEqual(p.read_text(),'hello')
    def test_missing(self):
        with tempfile.TemporaryDirectory() as d:
            s=main.Collector(main.arguments(['--proc',d])).collect()
            self.assertFalse(s['complete'])
            self.assertNotIn('python_routes_sockets ',main.metrics(s))
    def test_filter(self):
        c=main.parse_socket('0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 123',4,'TCP')
        self.assertTrue(main.matches(c,main.arguments(['--local-ip','127.0.0.0/8','--listen'])))
        self.assertFalse(main.matches(c,main.arguments(['--port','80'])))


class ObservatoryTests(unittest.TestCase):
    def test_counter_reset(self):
        self.assertEqual(main.counter_delta({'Tcp.InSegs': 10}, {'Tcp.InSegs': 2}, 1), {})

    def test_counter_delta(self):
        self.assertEqual(main.counter_delta({'Tcp.InSegs': 10}, {'Tcp.InSegs': 14}, 2)['Tcp.InSegs'], {'delta': 4, 'rate': 2})

    def test_gauge_excluded(self):
        self.assertEqual(main.counter_delta({'Tcp.CurrEstab': 1}, {'Tcp.CurrEstab': 3}, 1), {})

    def test_sparkline(self):
        self.assertEqual(main.sparkline([None, 0, 8], 3), '·▁█')

    def test_canvas(self):
        self.assertEqual(len(main.TrafficCanvas(8, 4).plot([None, 0, 8])), 4)

    def test_scope(self):
        self.assertEqual(main.scope_of('::'), 'wildcard')
        self.assertEqual(main.scope_of('127.0.0.1'), 'loopback')

    def test_neighbor(self):
        row = main.parse_neighbor('192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:ff * eth0')
        self.assertEqual(row.flags, 2)

    def test_unix(self):
        row = main.parse_unix_socket('000: 00000002 00000000 00010000 0001 01 123 /tmp/a b')
        self.assertEqual(row.path, '/tmp/a b')

    def test_ipv6_interface(self):
        row = main.parse_ipv6_interface('00000000000000000000000000000001 01 80 10 80 lo')
        self.assertEqual((row.address, row.prefix), ('::1', 128))

    def test_inventory(self):
        self.assertEqual(main.inventory_difference([{'id': 1}], [{'id': 2}], lambda r:r['id']), {'added':[{'id':2}], 'removed':[{'id':1}]})

    def test_namespace_mismatch(self):
        self.assertEqual(main.compare_inventory({'namespace':'a'}, {'namespace':'b'})['status'], 'unavailable')

    def test_history_bound(self):
        history = main.ObservatoryHistory(2)
        for _ in range(3):
            snapshot = {'namespace':'a', 'connections':[], 'interfaces':{}, 'counters':{}, 'sources':{'net/tcp':'complete','net/dev':'complete'}}
            history.update(snapshot)
        self.assertEqual(len(snapshot['history']), 2)

if __name__ == '__main__':
    unittest.main()
