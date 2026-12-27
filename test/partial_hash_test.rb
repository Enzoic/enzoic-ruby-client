require 'test/unit'
require_relative "../lib/enzoic"

# Unlike enzoic_test.rb, these don't make live calls, so they don't need an API key.
class PartialHashTest < Test::Unit::TestCase
  HASHES = %w[9d013adf8b7d9483e24e19fab304818b6a305bc5 788725120b2c81423c8da306843d808b878026c6].freeze
  ACCOUNT = '{"salt":"00","lastBreachDate":"2020-01-01","passwordHashesRequired":[{"hashType":1},{"hashType":2}]}'.freeze

  def setup
    @enzoic = Enzoic::Enzoic.new(apiKey: "key", secret: "secret")
    @calls = calls = []
    @responses = responses = [ACCOUNT]
    hashes = HASHES.dup
    @enzoic.define_singleton_method(:calc_credential_hash) { |*_args| hashes.shift }
    @enzoic.define_singleton_method(:make_rest_call) do |url, _method, _body|
      calls << url
      responses.shift
    end
  end

  def test_sends_10_characters_of_each_hash
    @responses << "404"
    @enzoic.check_credentials("test@enzoic.com", "password")

    assert_equal("https://api.enzoic.com/v1/credentials?partialHashes=9d013adf8b&partialHashes=788725120b", @calls[1])
  end

  def test_false_when_nothing_matches
    @responses << "404"
    assert_equal(false, @enzoic.check_credentials("test@enzoic.com", "password"))
  end

  def test_false_when_only_the_start_matches
    @responses << '{"candidateHashes":["9d013adf8bffffffffffffffffffffffffffffff"]}'
    assert_equal(false, @enzoic.check_credentials("test@enzoic.com", "password"))
  end

  def test_true_when_a_full_hash_matches
    @responses << %({"candidateHashes":["#{HASHES[1]}"]})
    assert_equal(true, @enzoic.check_credentials("test@enzoic.com", "password"))
  end
end
