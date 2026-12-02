require 'fileutils'
require 'open3'
require 'secret_string'
require 'time'
require 'keepass_kpscript/select'

module KeepassKpscript
  # KPScript API handling a KeePass database
  class Database
    # Constructor
    # At least 1 of password, password_enc or key_file is mandatory.
    #
    # @param kpscript [Kpscript] The KPScript instance handling this database
    # @param database_file [String] Database file path
    # @param password [String, SecretString, nil] Password opening the database, or nil if none
    # @param password_enc [String, SecretString, nil] Encrypted password opening the database, or nil if none
    # @param key_file [String, SecretString, nil] Key file path opening the database, or nil if none
    def initialize(kpscript, database_file, password: nil, password_enc: nil, key_file: nil)
      @kpscript = kpscript
      @database_file = database_file
      @password = password
      @password_enc = password_enc
      @key_file = key_file
      raise 'Please specify at least one of password, password_enc or key_file arguments' if @password.nil? && @password_enc.nil? && @key_file.nil?
    end

    # Securely select field values from entries.
    # Using this will make sure the entries' values are then erased from memory for security when exiting client code.
    # Try to not clone or extrapolate those values in other String variables.
    # If you have to, call SecretString.erase on those variables to also erase their content.
    #
    # Takes the same parameters as {#entries_string}.
    #
    # @yield Code called with the entries retrieved
    # @yieldparam values [Array<String>] The retrieved field values
    def with_entries_string(*, **)
      values = []
      begin
        values = entries_string(*, **).map { |str| SecretString.new(str) }
        yield values
      ensure
        values.each(&:erase)
      end
    end

    # Get field string values from entries.
    #
    # @param select [Select] The entries selector
    # @param field [String] Field to be selected
    # @param fail_if_not_exists [Boolean] Do we fail if the field does not exist?
    # @param fail_if_no_entry [Boolean] Do we fail if no entry was found?
    # @param spr [Boolean] Do we Spr-compile the value of the retrieved field?
    # @return [Array<String>] List of retrieved field values
    def entries_string(
      select,
      field,
      fail_if_not_exists: false,
      fail_if_no_entry: false,
      spr: false
    )
      args = [
        '-c:GetEntryString',
        select.to_s,
        "-Field:\"#{field}\""
      ]
      args << '-FailIfNotExists' if fail_if_not_exists
      args << '-FailIfNoEntry' if fail_if_no_entry
      args << '-Spr' if spr
      execute_kpscript(*args).split("\n")
    end

    # Edit field values from entries.
    #
    # @param select [Select] The entries selector
    # @param fields [Hash{String, Symbol => String, SecretString}] Set of `field name => field value` to be set
    # @param icon_idx [Integer, nil] Set the icon index, or nil if none
    # @param custom_icon_idx [Integer, nil] Set the custom icon index, or nil if none
    # @param expires [Boolean, nil] Edit the expires flag, or nil to leave it untouched
    # @param expiry_time [Time, nil] Expiry time or nil to leave it untouched
    # @param create_backup [Boolean] Should we create backup of entries before modifying them?
    def edit_entries(
      select,
      fields: {},
      icon_idx: nil,
      custom_icon_idx: nil,
      expires: nil,
      expiry_time: nil,
      create_backup: false
    )
      args = [
        '-c:EditEntry',
        select.to_s
      ] + fields.map do |field_name, field_value|
        SecretString.new("-set-#{field_name}:\"#{field_value.to_unprotected}\"", silenced_str: "-set-#{field_name}:\"#{field_value}\"")
      end
      args << "-setx-Icon:#{icon_idx}" if icon_idx
      args << "-setx-CustomIcon:#{custom_icon_idx}" if custom_icon_idx
      args << "-setx-Expires:#{expires ? 'true' : 'false'}" unless expires.nil?
      args << "-setx-ExpiryTime:\"#{expiry_time.strftime('%FT%T')}\"" if expiry_time
      args << '-CreateBackup' if create_backup
      execute_kpscript(*args)
    end

    # Retrieve a password for a given entry title
    #
    # @param title [String] Entry title
    # @return [String] Corresponding password
    def password_for(title)
      entries_string(@kpscript.select.fields(Title: title), 'Password').first
    end

    # Detach binaries.
    #
    # @param copy_to_dir [String, nil] Specify a directory in which binaries are extracted, or nil to extract next to the database file.
    #   If copy_to_dir is specified, then the directory will be created and a copy of the original database will be used
    #   to detach bins, leaving the original database untouched.
    def detach_bins(copy_to_dir: nil)
      if copy_to_dir.nil?
        execute_kpscript('-c:DetachBins')
      else
        # Make a temporary copy of the database (as the KPScript extraction is destructive)
        FileUtils.mkdir_p copy_to_dir
        # Make a copy of the database in the directory first
        tmp_database = "#{copy_to_dir}/#{File.basename(@database_file)}.tmp.kdbx"
        FileUtils.cp @database_file, tmp_database
        begin
          @kpscript.open(tmp_database, password: @password, password_enc: @password_enc, key_file: @key_file).detach_bins
        ensure
          # Remove temporary database
          File.unlink tmp_database
        end
      end
    end

    # Export the database
    #
    # @param format [String] Format to export to (see the KeePass Export dialog for possible values)
    # @param file [String] File path to export to
    # @param group_path [Array<String>, nil] Group path to export, or nil for all
    # @param xsl_file [String, nil] In case of transforming using XSL, this specifies the XSL file path to be used, or nil for none
    def export(format, file, group_path: nil, xsl_file: nil)
      args = [
        '-c:Export',
        "-Format:\"#{format}\"",
        "-OutFile:\"#{file}\""
      ]
      args << "-GroupPath:\"#{group_path.join('/')}\"" if group_path
      args << "-XslFile:\"#{xsl_file}\"" if xsl_file
      case execute_kpscript(*args)
      when /E: Unknown format!/
        raise "Unknown format: #{format}"
      end
    end

    private

    # Execute KPScript on our database with a given list of arguments.
    # Handle internally all arguments needed to open the database with the correct secrets.
    #
    # @param args [Array<String>] List of arguments
    # @return [String] The command stdout
    def execute_kpscript(*args)
      resulting_stdout = nil
      begin
        kdbx_args = ["\"#{@database_file}\""]
        {
          'pw' => @password,
          'pw-enc' => @password_enc,
          'keyfile' => @key_file
        }.each do |arg, var|
          kdbx_args << SecretString.new("-#{arg}:\"#{var.to_unprotected}\"", silenced_str: "-#{arg}:\"#{var.is_a?(SecretString) ? var.to_s : 'XXXXX'}\"") if var
        end
        resulting_stdout = @kpscript.run(kdbx_args + args.flatten)
      ensure
        # Make sure we erase secrets
        kdbx_args.each(&:erase)
      end
      resulting_stdout
    end
  end
end
