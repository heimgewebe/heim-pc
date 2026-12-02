{ pkgs, ... }:
{
  security.rtkit.enable = true;
  services.pipewire = {
    enable = true;
    alsa.enable = true;
    alsa.support32Bit = true;
    pulse.enable = true;
    jack.enable = true;
  };

  # Audiozentrale needs real ALSA audio/MIDI enumeration, not only
  # configured PipeWire endpoints, to establish physical presence.
  environment.systemPackages = [ pkgs.alsa-utils ];
}
