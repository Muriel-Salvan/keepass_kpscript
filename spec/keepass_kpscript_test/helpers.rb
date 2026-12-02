require 'stringio'
require 'keepass_kpscript'

module KeepassKpscriptTest
  module Helpers
    # Expect some calls to be done on KPScript
    #
    # As calls are done after this expectation is set, Open3 is setup as a spy, and the calls are
    # checked once the example has been run (see {#verify_calls_to_kpscript}).
    #
    # @param expected_calls [Array<Array(String, String, Hash)>] The list of `[call, mocked response]` pairs:
    #   - String: Mocked stdout
    #   - Hash{Symbol => Object}: More complete structure defining the mocked response:
    #     - `exit_status` (Integer): The command exit status
    #     - `stdout` (String): The command stdout
    def expect_calls_to_kpscript(expected_calls)
      @expected_kpscript_commands = expected_calls.map(&:first)
      # Commands given to KPScript are guarded by SecretStrings that get erased from memory once the
      # call is done: keep a copy of them when they are given to Open3, so that they can still be
      # checked afterwards.
      @called_kpscript_commands = []
      allow(Open3).to receive(:popen3) do |cmd, &block|
        @called_kpscript_commands << cmd.dup
        mocked_call = expected_calls.assoc(cmd)&.last
        # Do not mock unexpected calls: no real KPScript command will be executed, and the unexpected
        # call will be reported by verify_calls_to_kpscript.
        next if mocked_call.nil?

        mocked_call = { stdout: mocked_call } if mocked_call.is_a?(String)
        mocked_call[:exit_status] = 0 unless mocked_call.key?(:exit_status)
        wait_thr_double = instance_double(Process::Waiter)
        allow(wait_thr_double).to receive(:value) do
          wait_thr_value_double = instance_double(Process::Status)
          allow(wait_thr_value_double).to receive(:exitstatus) do
            mocked_call[:exit_status]
          end
          wait_thr_value_double
        end
        block.call(
          StringIO.new,
          StringIO.new(mocked_call[:stdout]),
          StringIO.new,
          wait_thr_double
        )
      end
    end

    # Verify that the calls to KPScript expected by expect_calls_to_kpscript have been done.
    #
    # This is done once the example is run, as calls are expected before being done.
    def verify_calls_to_kpscript
      return if @expected_kpscript_commands.nil?

      expect(@called_kpscript_commands).to eq @expected_kpscript_commands
    end
  end
end

RSpec.configure do |config|
  config.include KeepassKpscriptTest::Helpers

  config.before do
    # Make sure log debugs are not output on screen during tests
    # rubocop:disable-next RSpec/AnyInstance
    allow_any_instance_of(KeepassKpscript::Kpscript).to receive(:log_debug).and_yield
  end

  # Check the KPScript calls that were expected once the example has been run
  config.after do
    verify_calls_to_kpscript
  end
end
