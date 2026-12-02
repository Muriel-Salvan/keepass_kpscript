require 'keepass_kpscript/kpscript'

# Ruby API wrapping the KPScript CLI
module KeepassKpscript
  class << self
    # Get a KPScript instance from a given KPScript command line
    #
    # @param cmd [String] KPScript command line
    # @param debug [Boolean] Do we activate debugging logs?
    #   Warning: Those logs can contain passwords and secrets from your database. Only use it in a local environment.
    # @return [Kpscript] A KPScript instance
    def use(cmd, debug: false)
      Kpscript.new(cmd, debug:)
    end
  end
end
