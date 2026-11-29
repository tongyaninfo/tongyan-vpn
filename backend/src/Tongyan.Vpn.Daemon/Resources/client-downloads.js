(() => {
  const files = Array.from(document.querySelectorAll('#client-list tbody tr[data-arch]'));
  const platforms = document.getElementById('platforms');
  const buttons = Array.from(platforms.querySelectorAll('button[data-platform]'));
  const primary = document.getElementById('primary');
  const action = document.getElementById('primary-action');
  const label = document.getElementById('primary-label');
  const note = document.getElementById('primary-note');
  const versionField = document.getElementById('version-field');
  const versionOptions = document.getElementById('version-options');
  const iosPanel = document.getElementById('client-ios');
  const iosGuide = document.getElementById('ios-guide');
  const image = iosGuide.querySelector('img');
  const architectures = { any: '通用版', x86: 'x86 系列', arm64: 'ARM64' };
  const systems = { windows: 'Windows', macos: 'macOS', linux: 'Linux', android: 'Android', ios: 'iOS / iPadOS' };

  function loadGuide() {
    if (iosGuide.open && !image.hasAttribute('src')) {
      image.src = image.dataset.src;
      image.hidden = false;
    }
  }
  iosGuide.addEventListener('toggle', loadGuide);

  const hints = navigator.userAgentData;
  function detectSystem() {
    const ua = navigator.userAgent;
    const platform = (hints?.platform || navigator.platform || '').toLowerCase();
    // iPad 桌面模式可能自报 Macintosh；ChromeOS 也可能自报 Linux。
    if (platform === 'ios' || /iPad|iPhone|iPod/i.test(ua) ||
        (/mac/.test(platform) && navigator.maxTouchPoints > 1)) return 'ios';
    if (platform === 'android' || /Android/i.test(ua)) return 'android';
    if (/^win/.test(platform) || /Windows/i.test(ua)) return 'windows';
    if (/mac/.test(platform) || /Macintosh/i.test(ua)) return 'macos';
    if (!/CrOS|Chrome\s*OS/i.test(`${platform} ${ua}`) && (/linux/.test(platform) || /Linux/i.test(ua))) return 'linux';
    return '';
  }

  const deviceOs = detectSystem();
  let deviceArch = '';
  let selectedOs;
  let chosenByUser = false;

  function setAction(mode, title, href, detail) {
    action.hidden = !href;
    action.dataset.mode = mode;
    if (href) action.href = href;
    else action.removeAttribute('href');
    label.textContent = title;
    note.textContent = detail;
  }

  function selectPackage(entry) {
    const system = systems[selectedOs];
    if (entry) {
      const name = entry.querySelector('.file-name').textContent;
      setAction('download', `下载 ${system} 版`, entry.querySelector('a').href,
        `${architectures[entry.dataset.arch]} · ${name}`);
    } else {
      const detail = selectedOs === deviceOs && deviceArch
        ? '当前架构暂无匹配安装包，可手动选择其他版本。'
        : `请选择适合设备的 ${system} 版本。`;
      setAction('version', '', null, detail);
    }
  }

  function selectPlatform(os) {
    selectedOs = os;
    const available = files.filter(entry => entry.dataset.os === os);
    const isIos = os === 'ios';
    for (const button of buttons) {
      button.setAttribute('aria-pressed', String(button.dataset.platform === os));
    }
    versionField.hidden = true;
    iosPanel.hidden = !isIos;
    iosGuide.open = isIos;
    if (isIos) {
      setAction('guide', '查看 App Store 安装指引', '#ios-guide', '适用于 iPhone 和 iPad');
      loadGuide();
    } else if (available.length) {
      // 只有当前设备可用其探测结果；为其他系统准备安装包时保留手动选架构。
      const exact = os === deviceOs && available.find(entry => entry.dataset.arch === deviceArch);
      const selected = exact || available.find(entry => entry.dataset.arch === 'any');
      versionOptions.replaceChildren();
      for (const entry of available) {
        const choice = document.createElement('label');
        const radio = document.createElement('input');
        radio.type = 'radio';
        radio.name = 'client-architecture';
        radio.value = entry.dataset.arch;
        radio.checked = entry === selected;
        radio.addEventListener('change', () => {
          chosenByUser = true;
          selectPackage(entry);
        });
        const caption = document.createElement('span');
        caption.textContent = architectures[entry.dataset.arch];
        choice.append(radio, caption);
        versionOptions.append(choice);
      }
      versionField.hidden = available.length === 1 && !!selected;
      selectPackage(selected);
    } else {
      const detail = files.length === 0 ? '当前未提供可直接下载的安装包。'
        : os ? `暂未提供 ${systems[os]} 安装包。` : '未能识别设备系统，请从下方选择。';
      setAction('platform', '选择其他系统', '#platforms', detail);
    }
  }

  for (const button of buttons) {
    button.addEventListener('click', () => {
      chosenByUser = true;
      selectPlatform(button.dataset.platform);
      if (action.hidden) versionOptions.querySelector('input').focus();
      else action.focus();
    });
  }
  // 键盘进入架构组后保留焦点，避免迟到的设备识别结果重建选项。
  versionOptions.addEventListener('focusin', () => { chosenByUser = true; });
  action.addEventListener('click', event => {
    if (action.dataset.mode === 'platform') {
      event.preventDefault();
      buttons[0].focus();
    } else if (action.dataset.mode === 'guide') {
      iosGuide.open = true;
      loadGuide();
    }
  });

  selectPlatform(deviceOs);
  primary.hidden = false;
  platforms.hidden = false;
  document.getElementById('fallback').hidden = true;

  // 浏览器可能省略架构或拒绝高熵提示。此时保留通用包或手动选择；迟到的结果不得覆盖用户操作。
  if (hints?.getHighEntropyValues && files.some(entry => entry.dataset.os === deviceOs && entry.dataset.arch !== 'any')) {
    hints.getHighEntropyValues(['architecture', 'bitness']).then(({ architecture, bitness }) => {
      // arm 本身没有位宽；只收到处理器系列时，仍由用户确认具体版本。
      deviceArch = architecture === 'arm' ? (bitness ? `arm${bitness}` : '') : architecture;
      if (!chosenByUser && deviceArch) selectPlatform(deviceOs);
    }).catch(() => {});
  }
})();
