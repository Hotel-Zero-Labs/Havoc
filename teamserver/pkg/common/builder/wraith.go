package builder

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"Havoc/pkg/common"
	"Havoc/pkg/common/packer"
	"Havoc/pkg/handlers"
	"Havoc/pkg/logger"
	"Havoc/pkg/utils"
	"Havoc/pkg/win32"
)

// NewWraithBuilder creates a builder for the wraith payload.
// the wraith is a minimal pic agent that speaks the demon wire protocol.
// it has no post exploitation capabilities by design, operators extend it
// themselves. everything it needs is resolved through the peb at runtime
// which keeps the compiled image free of any import table.
func NewWraithBuilder(config BuilderConfig) *Builder {
	var builder = NewBuilder(config)

	builder.payloadName = "wraith"
	builder.mainSource  = "src/Wraith.c"
	builder.sourcePath = utils.GetTeamserverPath() + "/" + PayloadDir + "/Wraith"

	builder.compilerOptions.SourceDirs = []string{
		"src/core",
		"src/crypt",
		"src/main",
	}

	// the wraith only knows the dll entry. exe/service formats get rejected
	// at dispatch level already but zeroing them makes an accidental build
	// fail loudly instead of pulling demon mains into the compile
	builder.compilerOptions.Main.Dll = "src/main/MainDll.c"
	builder.compilerOptions.Main.Exe = ""
	builder.compilerOptions.Main.Svc = ""

	return builder
}

// newPayloadBuilder returns a fresh builder of the same kind. used by the
// raw binary path which compiles an inner dll first
func (b *Builder) newPayloadBuilder(config BuilderConfig) *Builder {
	if b.payloadName == "wraith" {
		return NewWraithBuilder(config)
	}

	return NewBuilder(config)
}

// WraithPatchConfig packs the config blob that gets baked into the wraith
// image. the listener part is byte identical to the demon config layout so
// the agent can parse it with the same parser the demon uses.
//
//	[ Sleep        ] int32
//	[ Jitter       ] int32
//	[ KillDate     ] int64
//	[ WorkingHours ] int32
//	[ Method       ] wstring
//	[ Rotation     ] int32
//	[ HostCount    ] int32
//	  [ Host       ] wstring
//	  [ Port       ] int32
//	[ Secure       ] int32
//	[ UserAgent    ] wstring
//	[ HeaderCount  ] int32
//	  [ Header     ] wstring
//	[ UriCount     ] int32
//	  [ Uri        ] wstring
//	[ ProxyEnabled ] int32
//	  [ Url/User/Pw ] wstring
func (b *Builder) WraithPatchConfig() ([]byte, error) {
	var (
		WraithConfig = packer.NewPacker(nil, nil)
		ConfigSleep  int
		ConfigJitter int
		err          error
	)

	logger.Debug(b.config.Config)

	if val, ok := b.config.Config["Sleep"].(string); ok {
		ConfigSleep, err = strconv.Atoi(val)
		if err != nil {
			if !b.silent {
				b.SendConsoleMessage("Error", "failed to convert Sleep string to int: "+err.Error())
			}
			return nil, err
		}
	} else {
		ConfigSleep = 30
	}

	if val, ok := b.config.Config["Jitter"].(string); ok {
		ConfigJitter, err = strconv.Atoi(val)
		if err != nil {
			if !b.silent {
				b.SendConsoleMessage("Error", "failed to convert Jitter string to int: "+err.Error())
			}
			return nil, err
		}
		if ConfigJitter < 0 || ConfigJitter > 100 {
			return nil, errors.New("Jitter has to be between 0 and 100")
		}
	}

	WraithConfig.AddInt(ConfigSleep)
	WraithConfig.AddInt(ConfigJitter)

	switch b.config.ListenerType {
	case handlers.LISTENER_HTTP:
		var (
			Config = b.config.ListenerConfig.(*handlers.HTTP)
			Port   int
		)

		Port, err = strconv.Atoi(Config.Config.PortConn)
		if Config.Config.PortConn != "" && err != nil {
			return nil, errors.New("Failed to parse the PortConn: " + Config.Config.PortConn)
		} else if Config.Config.PortConn == "" {
			Port, err = strconv.Atoi(Config.Config.PortBind)
			if err != nil {
				return nil, errors.New("Failed to parse the PortBind: " + Config.Config.PortBind)
			}
		}

		WraithConfig.AddInt64(Config.Config.KillDate)

		WorkingHours, err := common.ParseWorkingHours(Config.Config.WorkingHours)
		if err != nil {
			return nil, err
		}

		WraithConfig.AddInt32(WorkingHours)
		WraithConfig.AddWString("POST")

		// the wraith picks a random host on every request so the rotation
		// setting does not matter for it. still packed to keep the layout
		// identical to the demon config
		switch Config.Config.HostRotation {
		case "round-robin":
			WraithConfig.AddInt(0)
			break

		default:
			WraithConfig.AddInt(1)
			break
		}

		WraithConfig.AddInt(len(Config.Config.Hosts))
		for _, host := range Config.Config.Hosts {
			var HostPort []string

			HostPort = strings.Split(host, ":")
			host = HostPort[0]
			if len(HostPort) > 1 {
				/* seems like we specified host:port */
				var (
					Host = HostPort[0]
					Port int
				)

				if val, err := strconv.Atoi(HostPort[1]); err == nil {
					Port = val
				} else {
					logger.Error("Failed convert Port string to int: " + err.Error())
					return nil, err
				}

				WraithConfig.AddWString(common.GetInterfaceIpv4Addr(Host))
				WraithConfig.AddInt(Port)
			} else {
				/* seems like we specified host only. append the listener bind port to it */
				WraithConfig.AddWString(common.GetInterfaceIpv4Addr(HostPort[0]))
				WraithConfig.AddInt(Port)
			}
		}

		if Config.Config.Secure {
			WraithConfig.AddInt(win32.TRUE)
		} else {
			WraithConfig.AddInt(win32.FALSE)
		}
		WraithConfig.AddWString(Config.Config.UserAgent)

		if len(Config.Config.Headers) == 0 {
			if len(Config.Config.HostHeader) > 0 {
				WraithConfig.AddInt(2)
				WraithConfig.AddWString("Content-type: */*")
				WraithConfig.AddWString("Host: " + Config.Config.HostHeader)
			} else {
				WraithConfig.AddInt(1)
				WraithConfig.AddWString("Content-type: */*")
			}
		} else {
			if len(Config.Config.HostHeader) > 0 {
				Config.Config.Headers = append(Config.Config.Headers, "Host: "+Config.Config.HostHeader)
			}

			WraithConfig.AddInt(len(Config.Config.Headers))
			for _, headers := range Config.Config.Headers {
				WraithConfig.AddWString(headers)
			}
		}

		if len(Config.Config.Uris) == 0 {
			WraithConfig.AddInt(1)
			WraithConfig.AddWString("/")
		} else {
			WraithConfig.AddInt(len(Config.Config.Uris))
			for _, uri := range Config.Config.Uris {
				WraithConfig.AddWString(uri)
			}
		}

		// adding proxy connection info
		if Config.Config.Proxy.Enabled {
			WraithConfig.AddInt(win32.TRUE)

			var ProxyUrl = fmt.Sprintf("%v://%v:%v", Config.Config.Proxy.Type, Config.Config.Proxy.Host, Config.Config.Proxy.Port)

			WraithConfig.AddWString(ProxyUrl)
			WraithConfig.AddWString(Config.Config.Proxy.Username)
			WraithConfig.AddWString(Config.Config.Proxy.Password)
		} else {
			WraithConfig.AddInt(win32.FALSE)
		}

		break

	default:
		return nil, errors.New("the wraith only speaks http(s) at the moment")
	}

	return WraithConfig.Buffer(), nil
}
