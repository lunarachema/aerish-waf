package main

// The key of the engine's control port, shared by every gateway pod and the Console. The
// installation only makes an empty Secret, because a plain YAML file cannot hold a random
// value. The first gateway pod fills it.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const controlKeyName = "control-key"

var keyForm = regexp.MustCompile(`^[0-9a-f]{48}$`)

func controlKey(ctx context.Context, c client.Client, id types.NamespacedName) (string, error) {
	for {
		var s core.Secret
		if err := c.Get(ctx, id, &s); apierrors.IsNotFound(err) || apierrors.IsForbidden(err) || ctx.Err() != nil {
			return "", fmt.Errorf("the Secret %s: %w", id, errors.Join(err, ctx.Err()))
		} else if err != nil { // the API server is away; ending here would only make the pauses longer
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
			continue
		}
		if key := string(s.Data[controlKeyName]); keyForm.MatchString(key) {
			return key, nil
		} else if key != "" {
			return "", fmt.Errorf("the Secret %s: %s must be 48 characters 0-9 a-f. Remove the entry to get a new one", id, controlKeyName)
		}
		raw := make([]byte, 24)
		if _, err := rand.Read(raw); err != nil {
			return "", err
		}
		if s.Data == nil {
			s.Data = map[string][]byte{}
		}
		s.Data[controlKeyName] = []byte(hex.EncodeToString(raw))
		err := c.Update(ctx, &s)
		if err != nil && !apierrors.IsConflict(err) {
			return "", fmt.Errorf("the Secret %s: %w", id, err)
		}
		// Read again: another pod may have been faster.
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
