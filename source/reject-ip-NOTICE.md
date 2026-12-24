# Destination IP snapshot, 2026-12-21

This one-time replacement starts from the listed inputs and the two
maintainer-selected networks `114.114.112.0/21` and `114.230.172.0/22`.
The latter includes the observed START streaming destination 114.230.172.38.
Both originally applied across all ports. On 2026-12-25 the maintainer removed
114.230.172.0/22 from the shared rejection coverage; the permanent exclusion
is maintained in reject-ip-exclusions.list, including future upstream imports.
No previous IP entry was carried forward solely
because of its presence in the earlier subscription.

The existing filter build supplies the 89 collapsed base prefixes from
AdGuard filter 1. Its IP coverage matched the snapshot below. The other
inputs and the two selected networks form the static supplement. IP overlaps
are collapsed again when the partitions are combined. The domain feeds and
their original build fingerprints are unchanged.

The [Surge Modules directory](https://son.zhiaon.top/) was used to locate
advertising and rejection rule sets. The table records the seven direct feeds
and additional directory files contributing IP rows. Entries without IP rows
in the directory are omitted. One indexed link (WenJunDuan/Rlues,
rule/ExtrmReject.list) returned 404 and was not used.

Only unconditional destination CIDRs, DNS-filter IP literals and exactly
representable IP expressions were included. Domain lookups, hosts sinkholes,
ASN expansion, conditional rules and port-specific patterns were excluded.
Non-public entries removed: 0.0.0.0/24, 0.0.0.1/32, 10.72.25.0/24, 169.254.169.254/32.
CIDRs with host bits were normalized within existing explicit prefixes.
Counts are per input before cross-source deduplication.

SukkaW/Surge retains its [AGPL-3.0 licence](https://github.com/SukkaW/Surge).
See also [AdGuard and AdAway attribution](reject-upstream-NOTICE.md).
The source URLs below identify their respective maintainers and upstream terms.

| Source | IP rows or projected CIDRs | Public prefixes | SHA-256 |
| --- | ---: | ---: | --- |
| https://adguardteam.github.io/HostlistsRegistry/assets/filter_2.txt | 0 | 0 | `bc11c9c25e3ed762fcf6858494c001c7c14ed48ee1f1d7b1a35e8060c4772032` |
| https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt | 99 | 89 | `b6812152e45687d3a71daa5f6299da632fb11026539885d02288dac55d272c39` |
| https://adguardteam.github.io/HostlistsRegistry/assets/filter_59.txt | 0 | 0 | `81c59816bcf8a3e52e2125f1d4ba174c75ecbc364b9ad4bcc168f46adb255cc6` |
| https://adguardteam.github.io/HostlistsRegistry/assets/filter_27.txt | 0 | 0 | `ddc1bf81b621cb9ba1431dcbd0ad77cbf7406db2ec7a74c2086f11f270219887` |
| https://raw.githubusercontent.com/SukkaW/Surge/master/Source/non_ip/reject.conf | 52 | 51 | `fc19efe886cfd7219f1a5ca9cff7a7843b4562be256d34cad97f760028a60f8f` |
| https://ruleset.skk.moe/List/non_ip/reject.conf | 51 | 51 | `e35d7d685c4bdf41d92fbe798fa5c61b4658b69438dc69f689c716b94951c1b5` |
| https://raw.githubusercontent.com/tickmao/Rules/master/Surge/Rules/Reject.list | 187 | 186 | `d9480a8122fdaa66490563e534cd09b78c500771615cf61c4d4d98a67904293e` |
| https://ruleset.skk.moe/List/ip/reject.conf | 765 | 762 | `313124d1ead6dafadad17238c406416bdd83745518c11d65c73dafd880099a5a` |
| https://raw.githubusercontent.com/tickmao/Rules/master/Surge/Rules/Ads_SukkaW.list | 489 | 486 | `e1809d65c9adac7c7278156b44a39f4a9e42439056127f620a3cf5e31555311f` |
| https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Rules/Ads_DiDiChuXing.list | 7 | 7 | `68693317870c4e6ab99586ae81c03f22b0548277426f0a2d913fc065225afc5a` |
| https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Rules/Ads_Dlerio.list | 57 | 55 | `41d00d8ad88bcd04205be4f86df78a6c07947a1e80db2fd42b092aa60e60f4f0` |
| https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Rules/Ads_SukkaW.list | 51 | 51 | `0cc03e0948941fa2c8213bf3d9e25af3ce0f04d44f9221b0eaecc03b014b32dd` |
| https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Rules/Reject.list | 22 | 21 | `c26a144df0a6b8f378522018697233fe7366720441d2ed39d63503cb41da12a2` |
| https://raw.githubusercontent.com/Repcz/Tool/X/Surge/Custom/Ads_DiDiChuXing.list | 7 | 7 | `0d8821ef817027277bb006105fa62ec201febfaa0636caa430f5c2987659b91d` |
| https://raw.githubusercontent.com/HotKids/Rules/master/Surge/RULE-SET/Block.list | 8 | 8 | `98964e93a5fb693a2991867efa55c57c7d07a26c0bf32f64d4cd62aa9537c14b` |
| https://raw.githubusercontent.com/Vaerios/Nyora/Surge/Rules/non_ip/reject.list | 51 | 51 | `c911d9e59eadc2bf81c27c98cd9cda3f06b0838f005bef12ec71bfdf53d07d89` |
| https://raw.githubusercontent.com/Vaerios/Nyora/Surge/Rules/ip/reject.list | 765 | 762 | `8b086333be4d7e6760e2ce100b839e3126dda94b8502e661cdab5f6e2c92c8bf` |
| https://raw.githubusercontent.com/deezertidal/Surge_Module/master/rule/ADLite.list | 128 | 108 | `f16a857b7736df5c0b12163392f92c199ce00ec645e44ea14ddafc26090d7622` |
| https://raw.githubusercontent.com/deezertidal/Surge_Module/master/rule/AntiAD.list | 1163 | 1044 | `1e5f1bde3b30450c39d63e881d09e10fb49d2c814931ef4bc3591d90b93f89cb` |
| https://raw.githubusercontent.com/Masamisuki/Tool/main/Rules/Ads_DiDiChuXing.list | 7 | 7 | `68693317870c4e6ab99586ae81c03f22b0548277426f0a2d913fc065225afc5a` |
| https://raw.githubusercontent.com/Masamisuki/Tool/main/Rules/Ads_Dlerio.list | 57 | 55 | `41d00d8ad88bcd04205be4f86df78a6c07947a1e80db2fd42b092aa60e60f4f0` |
| https://raw.githubusercontent.com/Masamisuki/Tool/main/Rules/Ads_SukkaW.list | 51 | 51 | `0cc03e0948941fa2c8213bf3d9e25af3ce0f04d44f9221b0eaecc03b014b32dd` |
| https://raw.githubusercontent.com/Masamisuki/Tool/main/Rules/Reject.list | 22 | 21 | `c26a144df0a6b8f378522018697233fe7366720441d2ed39d63503cb41da12a2` |

## Surge Modules inline rules, 2026-12-21

The [catalogue](https://son.zhiaon.top/) listed 1,871 modules. Matching their
slugs to the published raw files yielded 477 direct destination CIDR rejection
rows in 57 modules. The union adds 859 IPv4 and six IPv6 addresses to the
preceding snapshot. Only public destinations under [Rule] with REJECT,
REJECT-DROP or REJECT-NO-DROP were used. This IP set uses the caller's
rejection policy. Requests with additional conditions, routing-only entries,
host mappings and standalone observation lists are outside this import.

Two broad entries account for 767 additional destinations. PDDPure lists
114.110.96.0/23, which already contained one rejected address. The Tencent
Video module spells its /24 as 183.201.213.194/24, normalized to 183.201.213.0/24.
These entries cover all services on these networks. Six readable linked
rejection lists contributed no further public IP addresses. The referenced
blackmatrix7 script/zhihu/zhihu_remove_ads.list returned HTTP 404.

| Module source | Direct rejection rows |
| --- | ---: |
| [adultraplus](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/adultraplus.sgmodule) | 2 |
| [alibabacloud](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/alibabacloud.sgmodule) | 1 |
| [aliyundrive-remove-ads](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/aliyundrive-remove-ads.sgmodule) | 1 |
| [appremoveads](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/appremoveads.sgmodule) | 5 |
| [baidutieba](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/baidutieba.sgmodule) | 1 |
| [black-http-dns](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/black-http-dns.sgmodule) | 83 |
| [blockads-2](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/blockads-2.sgmodule) | 38 |
| [blockadvertisers](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/blockadvertisers.sgmodule) | 1 |
| [chinamobile](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/chinamobile.sgmodule) | 1 |
| [chinatelecom](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/chinatelecom.sgmodule) | 2 |
| [didibike](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/didibike.sgmodule) | 1 |
| [dns-4](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/dns-4.sgmodule) | 67 |
| [drpeng](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/drpeng.sgmodule) | 1 |
| [fanqienovel](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/fanqienovel.sgmodule) | 6 |
| [fanqienovel-2](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/fanqienovel-2.sgmodule) | 6 |
| [generalsettings](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/generalsettings.sgmodule) | 42 |
| [httpdns-block](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/httpdns-block.sgmodule) | 46 |
| [httpdns-block-beta](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/httpdns-block-beta.sgmodule) | 46 |
| [huaweiaspiegelbot](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/huaweiaspiegelbot.sgmodule) | 1 |
| [iqiyi](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/iqiyi.sgmodule) | 5 |
| [iqiyi-video-remove-ads](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/iqiyi-video-remove-ads.sgmodule) | 3 |
| [jd](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/jd.sgmodule) | 2 |
| [jd-com](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/jd-com.sgmodule) | 2 |
| [jdpure](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/jdpure.sgmodule) | 6 |
| [kuaidi100](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/kuaidi100.sgmodule) | 1 |
| [kuwo-remove-ads](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/kuwo-remove-ads.sgmodule) | 1 |
| [meituan-adblock](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/meituan-adblock.sgmodule) | 24 |
| [module-12](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/module-12.sgmodule) | 2 |
| [module-3](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/module-3.sgmodule) | 1 |
| [module-32](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/module-32.sgmodule) | 1 |
| [module-33](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/module-33.sgmodule) | 1 |
| [module-34](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/module-34.sgmodule) | 1 |
| [module-4](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/module-4.sgmodule) | 2 |
| [module-5](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/module-5.sgmodule) | 2 |
| [module-9](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/module-9.sgmodule) | 3 |
| [myfriday-remove-ads](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/myfriday-remove-ads.sgmodule) | 1 |
| [neteasedashen](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/neteasedashen.sgmodule) | 4 |
| [pddpure](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/pddpure.sgmodule) | 6 |
| [qqksong-remove-ads](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/qqksong-remove-ads.sgmodule) | 1 |
| [qqmusic](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/qqmusic.sgmodule) | 1 |
| [routing-rules](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/routing-rules.sgmodule) | 4 |
| [sanqi-adblock](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/sanqi-adblock.sgmodule) | 6 |
| [soul](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/soul.sgmodule) | 5 |
| [soul-remove-ads](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/soul-remove-ads.sgmodule) | 7 |
| [taobaoglobal](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/taobaoglobal.sgmodule) | 6 |
| [tencent-video-remove-ads](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/tencent-video-remove-ads.sgmodule) | 1 |
| [tencentvideoadblock](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/tencentvideoadblock.sgmodule) | 1 |
| [tencentvideohd-ipad](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/tencentvideohd-ipad.sgmodule) | 1 |
| [tieba-6](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/tieba-6.sgmodule) | 1 |
| [tieba-remove-ads](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/tieba-remove-ads.sgmodule) | 1 |
| [xianyupure](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/xianyupure.sgmodule) | 6 |
| [xiaocanpure](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/xiaocanpure.sgmodule) | 1 |
| [xiaoxiaoyouxuan](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/xiaoxiaoyouxuan.sgmodule) | 1 |
| [zhibo8-adblock-lite](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/zhibo8-adblock-lite.sgmodule) | 7 |
| [zhihu-2](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/zhihu-2.sgmodule) | 5 |
| [zhihu-3](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/zhihu-3.sgmodule) | 1 |
| [zhihublock-2](https://github.com/zhiaon/surge-modules/blob/85eb17cb37886314f3a9645dd344e96dc1252e39/raw/zhihublock-2.sgmodule) | 2 |
