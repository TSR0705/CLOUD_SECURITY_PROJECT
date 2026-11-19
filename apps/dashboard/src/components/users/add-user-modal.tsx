'use client';

import React from 'react';
import { UserFormModal } from './user-form-modal';
import type { AddUserInput } from '../../lib/types/domain';

export interface AddUserModalProps {
  isOpen: boolean;
  onClose: () => void;
  onAddUser: (data: AddUserInput) => Promise<void>;
}

export function AddUserModal({ isOpen, onClose, onAddUser }: AddUserModalProps) {
  return (
    <UserFormModal
      mode="add"
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={(v) =>
        onAddUser({
          name: v.name,
          username: v.username,
          email: v.email,
          role: v.role,
          password: v.password,
        })
      }
    />
  );
}
