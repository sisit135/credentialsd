if get_option('uhid_pcsc')
  install_data(
    'credentialsd_uhid.py',
    rename: 'credentialsd-uhid',
    install_dir: bindir,
    install_mode: 'rwxr-xr-x',
  )
  install_data('credentialsd-uhid.service', install_dir: prefix / 'lib/systemd/system')
endif
if get_option('uhid_hybrid')
  install_data('60-credentialsd-hybrid-uhid.rules', install_dir: prefix / 'lib/udev/rules.d')
  install_data('credentialsd_uhid_hybrid.py', rename: 'credentialsd-uhid-hybrid',
    install_dir: bindir, install_mode: 'rwxr-xr-x')
  install_data('credentialsd_uhid.py', install_dir: prefix / 'lib/credentialsd/uhid')
  install_data('credentialsd_uhid_qt.py', install_dir: prefix / 'lib/credentialsd/uhid')
  install_data('credentialsd_uhid_browser.py', install_dir: prefix / 'lib/credentialsd/uhid')
  install_data('credentialsd-hybrid-browser.service', install_dir: prefix / 'lib/systemd/user')
endif
install_data('70-credentialsd-uhid.rules', install_dir: prefix / 'lib/udev/rules.d')
install_data('credentialsd-uhid.conf', install_dir: prefix / 'lib/modules-load.d')
install_data('README.md', install_dir: prefix / 'share/doc/credentialsd/uhid')
install_data('HYBRID.md', install_dir: prefix / 'share/doc/credentialsd/uhid')
python_uhid = find_program('python3')
test('credentialsd-uhid protocol tests', python_uhid,
  args: ['-m', 'unittest', 'discover', '-s', meson.current_source_dir() / 'tests', '-v'],
  env: ['PYTHONPATH=' + meson.current_source_dir()],
)
