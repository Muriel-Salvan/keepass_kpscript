require_relative 'lib/keepass_kpscript/version'

Gem::Specification.new do |s|
  s.name = 'keepass_kpscript'
  s.version = KeepassKpscript::VERSION
  s.summary = 'Keepass KPScript'
  s.homepage = 'https://github.com/Muriel-Salvan/keepass_kpscript'
  s.authors = ['Muriel Salvan']
  s.email = ['muriel@x-aeon.com']
  s.license = 'BSD-3-Clause'
  s.description = 'Ruby API to handle Keepass databases using KPScript'
  s.required_ruby_version = '~> 4.0'
  s.metadata['rubygems_mfa_required'] = 'true'

  s.files = Dir['*.{md,txt}', '{lib}/**/*']
  s.executables = Dir['bin/*'].map { |exe_file| File.basename(exe_file) }
  s.extra_rdoc_files = Dir['*.md'] + Dir['{docs,examples}/**/*']

  # Dependencies
  # To handle the passwords and keyfiles securely
  s.add_dependency 'secret_string', '~> 1.1'
end
