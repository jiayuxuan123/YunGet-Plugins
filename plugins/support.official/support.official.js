/*
 * support.official - YunGet 官方支持入口插件。
 *
 * WHAT IT DOES
 *   它不注册任何解析器或钩子：唯一的内容是 manifest 里的 `supportEntries`
 *   （说明文字、微信赞赏码图片、项目主页链接），宿主的「支持开发」页会读取并渲染。
 *
 *   这个插件存在的意义是验证 P7 的扩展点：支持页内容从"写死在 App 里"变成
 *   "由插件提供"。装上它，支持页出现内容；卸载它，支持页回到内置兜底 ——
 *   两个状态都不应报错，这就是它作为"实现测试"的价值。
 *
 * CONVENTIONS
 *   1. defineMeta 的 id/version 必须与 turbodl-plugin.json、plugins.json 逐字一致
 *      （安装时宿主会拿签过名的脚本自报值与索引比对，不一致拒绝安装）。
 *   2. 本插件不调用任何宿主能力，permissions 是空数组 —— 权限预览里应显示"无"。
 *   3. 赞赏码是远程图片（manifest 是纯文本带不了二进制），宿主用公共图片加载器取图。
 */

plugin.requires({ permissions: ['log'], abiMajor: 1 });

plugin.defineMeta({ id: 'support.official', name: '官方支持入口', version: '1.0.0' });

plugin.onInit(function () {
  host.log.info('support.official ready: support entries come from the manifest');
});
