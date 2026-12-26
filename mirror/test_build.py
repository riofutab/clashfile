import tempfile
import unittest
from pathlib import Path

from mirror.build import build, mirror_paths

BASE = 'https://cdn.jsdelivr.net/gh/riofutab/clashfile@'


class MirrorTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.previous, self.out = Path(tmp.name, 'previous'), Path(tmp.name, 'out')

    def test_只取未注释的镜像地址并去重(self):
        ini = '\n'.join([
            f'ruleset=🤖 OpenAi,{BASE}rules-dist/a/b/master/x.list',
            f'ruleset=🎯 全球直连,clash-classic:{BASE}rules-dist/c/d/release/y.txt',
            f'ruleset=🎥 奈飞视频,{BASE}rules-dist/a/b/master/x.list',
            f';ruleset=🛑 广告拦截,{BASE}rules-dist/a/b/master/off.list',
            f'ruleset=🤖 OpenAi,{BASE}master/OpenAI.list',
        ])
        self.assertEqual(mirror_paths(ini), ['a/b/master/x.list', 'c/d/release/y.txt'])

    def test_路径不能跳出输出目录(self):
        with self.assertRaises(ValueError):
            mirror_paths(f'ruleset=x,{BASE}rules-dist/a/../../x.list')

    def test_上游失败时沿用上一版(self):
        old = self.previous / 'a/b/master/x.list'
        old.parent.mkdir(parents=True)
        old.write_bytes(b'DOMAIN,old.com\n')
        bodies = {'a/b/master/x.list': b'', 'a/b/master/y.list': b'DOMAIN,new.com\n'}
        result = build(sorted(bodies), self.previous, self.out, fetch=bodies.get)
        self.assertEqual(result, (['a/b/master/x.list'], []))
        self.assertEqual((self.out / 'a/b/master/x.list').read_bytes(), b'DOMAIN,old.com\n')
        self.assertEqual((self.out / 'a/b/master/y.list').read_bytes(), b'DOMAIN,new.com\n')

    def test_没有上一版时报告缺失(self):
        result = build(['a/b/master/x.list'], self.previous, self.out, fetch=lambda path: b'')
        self.assertEqual(result, ([], ['a/b/master/x.list']))


if __name__ == '__main__':
    unittest.main()
