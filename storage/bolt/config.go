package bolt

import (
	"github.com/asdine/storm/v3"
	bolt "go.etcd.io/bbolt"

	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

type settingsBackend struct {
	db *storm.DB
}

func (s settingsBackend) Get() (*settings.Settings, error) {
	set := &settings.Settings{}
	return set, get(s.db, "settings", set)
}

func (s settingsBackend) Save(set *settings.Settings) error {
	return save(s.db, "settings", set)
}

func (s settingsBackend) SaveApproved(set *settings.Settings, approval users.WriteApproval) error {
	return s.db.Bolt.Update(func(tx *bolt.Tx) error {
		if err := (usersBackend{db: s.db}).checkApproval(tx, &approval, 0); err != nil {
			return err
		}
		return s.db.WithTransaction(tx).Set("config", "settings", set)
	})
}

func (s settingsBackend) GetServer() (*settings.Server, error) {
	server := &settings.Server{}
	return server, get(s.db, "server", server)
}

func (s settingsBackend) SaveServer(server *settings.Server) error {
	return save(s.db, "server", server)
}
